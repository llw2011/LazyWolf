package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"lazywolf/internal/keys"
	"lazywolf/internal/store"
	"lazywolf/internal/wgnet"
)

// Source provides consistent store views; *store.Store implements it.
type Source interface {
	EngineView() store.EngineView
}

const nicID tcpip.NICID = 1

// Engine is a running WireGuard service proxy.
type Engine struct {
	cfg      Config
	serverIP netip.Addr
	src      Source
	isLocal  func(string) bool

	bind  *wgnet.UDPBind
	tun   *wgnet.NetTun
	stack *stack.Stack
	dev   *device.Device

	snap atomic.Pointer[snapshot]
	// connectPath is store.ConnectPathDirect or Enhanced; see hub.go.
	connectPath atomic.Value
	flows       *flowTable
	rl          *limiter       // new flows per (device, service), login-type services
	dnsRL       *limiter       // DNS queries per device
	dns         netip.AddrPort // invalid = in-tunnel DNS disabled

	capWarn         denyLimiter   // one flow-cap warning per device per RateCooldown
	warnings        warningLog    // bounded, process-local strict connection-limit history
	auditDropped    atomic.Uint64 // events dropped because audit receiver was full
	auditFirstDrop  atomic.Int64  // unix nano of first drop in this process, 0 if none
	auditLastDrop   atomic.Int64  // unix nano of most recent drop in this process
	auditInvalidIDs atomic.Uint64 // events containing noncanonical identifiers
	// preferFallback holds "svcID>fallback" for local services that
	// refused on 127.0.0.1 but answered on their configured address; such
	// services are dialed there first (avoids Windows' ~2 s retry on a
	// refused loopback connect each time). Cleared when a Sync runs.
	preferFallback sync.Map
	fallbackLogged sync.Map // same keys; the fallback is logged once per service

	ctx    context.Context
	cancel context.CancelFunc

	syncMu    sync.Mutex // serializes Sync; guards the fields below
	peers     map[keys.PublicKey]peerState
	nicAddrs  map[netip.Addr]bool // service VIPs currently on the NIC
	startSet  store.Settings
	warnedSet store.Settings
	closed    bool
	denyLog   denyLimiter
	closeOnce sync.Once

	watch    peerWatch     // first handshake / endpoint change logging (peerlog.go)
	presence presenceWatch // online set changes for the console status stream
}

// Start brings the engine up: binds the UDP port, configures the server
// key, adds the current peers and service addresses. cfg.PrivateKey is
// zeroed. The caller should then call Sync after every store change.
func Start(cfg Config, src Source) (*Engine, error) {
	defer cfg.PrivateKey.Zero()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	e := &Engine{
		cfg:      cfg,
		serverIP: cfg.ServerIP(),
		src:      src,
		isLocal:  cfg.isLocal,
		flows:    newFlowTable(),
		rl:       newLimiter(cfg.RateWindow, cfg.RateMax, cfg.RateCooldown),
		dnsRL:    newLimiter(cfg.DNSRateWindow, cfg.DNSRateMax, cfg.DNSRateCooldown),
		capWarn:  denyLimiter{every: cfg.RateCooldown},
		peers:    map[keys.PublicKey]peerState{},
		nicAddrs: map[netip.Addr]bool{},
		startSet: store.Settings{ListenPort: cfg.ListenPort, MTU: cfg.MTU, DeviceCIDR: cfg.DeviceCIDR, ServiceCIDR: cfg.ServiceCIDR, RelayMode: cfg.RelayMode, RelayListen: cfg.RelayListen, RelayURL: cfg.RelayURL, RelaySPKISHA256: cfg.RelaySPKISHA256},
	}
	e.cfg.PrivateKey = keys.PrivateKey{}
	e.warnedSet = e.startSet
	e.presence.init()
	e.ctx, e.cancel = context.WithCancel(context.Background())
	e.dns = cfg.DNSUpstream
	if !e.dns.IsValid() {
		e.dns = systemResolver()
	}

	if err := e.buildStack(); err != nil {
		e.Close()
		return nil, err
	}
	e.bind = &wgnet.UDPBind{Addr: cfg.ListenAddr, OnNewSource: e.sourceSeen}
	e.dev = device.NewDevice(e.tun, e.bind, wgnet.NewLogger(e.cfg.logf, e.cfg.Verbose))

	conf := appendInterfaceConfig(nil, &cfg.PrivateKey, cfg.ListenPort)
	err := e.dev.IpcSetOperation(bytes.NewReader(conf))
	clear(conf)
	if err != nil {
		e.Close()
		return nil, fmt.Errorf("engine: configure device: %w", scrub(err))
	}
	if err := e.dev.Up(); err != nil {
		e.Close()
		return nil, fmt.Errorf("engine: listen on UDP %s: %w", e.listenString(), scrub(err))
	}
	if err := e.Sync(); err != nil {
		e.Close()
		return nil, err
	}
	dns := "disabled (no resolver found)"
	if e.dns.IsValid() {
		dns = e.dns.String()
	}
	e.cfg.logf("engine: WireGuard listening on UDP %s, MTU %d, server %s, services %s, DNS %s:53 -> %s",
		e.listenString(), cfg.MTU, e.serverIP, cfg.ServiceCIDR, e.serverIP, dns)
	return e, nil
}

func (e *Engine) listenString() string {
	a := e.cfg.ListenAddr
	if !a.IsValid() {
		a = netip.IPv4Unspecified()
	}
	port := e.cfg.ListenPort
	if e.bind != nil {
		if p := e.bind.BoundPort(); p != 0 {
			port = p
		}
	}
	return netip.AddrPortFrom(a, port).String()
}

func (e *Engine) buildStack() error {
	e.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := e.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fmt.Errorf("engine: enable TCP SACK: %v", err)
	}
	tcpFwd := tcp.NewForwarder(e.stack, 0, 1024, e.handleTCP)
	e.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(e.stack, e.handleUDP)
	e.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	e.tun = wgnet.NewNetTun(e.cfg.MTU)
	if err := e.stack.CreateNIC(nicID, e.tun.LinkEndpoint()); err != nil {
		return fmt.Errorf("engine: create NIC: %v", err)
	}
	if err := e.addNICAddr(e.serverIP); err != nil {
		return err
	}
	// Promiscuous + spoofing: TCP/UDP to any address of the service range
	// reaches the forwarders, so a flow to an unused virtual IP is
	// refused (RST) and logged like a wrong port instead of timing out.
	// acceptInbound keeps everything else out before the netstack sees it.
	if err := e.stack.SetPromiscuousMode(nicID, true); err != nil {
		return fmt.Errorf("engine: NIC promiscuous mode: %v", err)
	}
	if err := e.stack.SetSpoofing(nicID, true); err != nil {
		return fmt.Errorf("engine: NIC spoofing: %v", err)
	}
	e.tun.Accept = e.acceptInbound
	e.tun.HubForward = e.hubForward
	e.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
	return nil
}

// acceptInbound decides which decrypted packets enter the netstack, by
// destination and IP protocol: the server address (DNS, ping), and the
// service range: TCP and UDP to any address of it (the forwarders refuse
// and log unused ones), anything else (ICMP echo) only to a configured
// virtual IP. Packets to other addresses (another device, a LAN or
// internet address a client routes into the tunnel) are dropped silently,
// as before promiscuous mode.
func (e *Engine) acceptInbound(dst netip.Addr, proto uint8) bool {
	if dst == e.serverIP {
		return true
	}
	if !e.cfg.ServiceCIDR.Contains(dst) {
		return false
	}
	switch proto {
	case uint8(header.TCPProtocolNumber), uint8(header.UDPProtocolNumber):
		return true
	}
	s := e.snap.Load()
	return s != nil && s.vips[dst]
}

func (e *Engine) addNICAddr(a netip.Addr) error {
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(a.As4()).WithPrefix(),
	}
	if err := e.stack.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("engine: add address %s: %v", a, err)
	}
	return nil
}

// Sync applies the store's current state: new authorization snapshot,
// peer additions/removals via IpcSet, service addresses on the netstack,
// and closes live flows that are no longer authorized. It is cheap when
// nothing relevant changed and safe to call concurrently.
func (e *Engine) Sync() error {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	if e.closed {
		return errors.New("engine: closed")
	}
	v := e.src.EngineView()
	defer v.Wipe()
	// A pending range change must never make the OS dial a device as a
	// LAN service while the netstack still has its original route.
	if e.cfg.DeviceCIDR != v.Settings.DeviceCIDR {
		v.AppSessions = nil
	}

	isLocal := e.isLocal
	if isLocal == nil {
		isLocal = localDetector()
	}
	s := buildSnapshot(&v, e.serverIP, isLocal)
	e.setConnectPath(v.Settings.ConnectPath)
	// Only the fields fixed at start need a restart; Endpoint and the claim
	// TTL are read when a device config is issued.
	if set := restartSettings(v.Settings); set != e.warnedSet {
		e.warnedSet = set
		if set != e.startSet {
			e.cfg.logf("engine: settings changed (port/MTU/ranges); restart LazyWolf to apply them")
		}
	}

	// 1. New flows are judged by the new snapshot from here on.
	e.snap.Store(s)

	// 2. Service addresses that appeared go on the NIC first.
	var errs []error
	for vip := range s.vips {
		if !e.nicAddrs[vip] && e.cfg.ServiceCIDR.Contains(vip) {
			if err := e.addNICAddr(vip); err != nil {
				errs = append(errs, err)
				continue
			}
			e.nicAddrs[vip] = true
		}
	}

	// 3. Close live flows the new snapshot no longer allows (revoked
	// device, removed grant, deleted or retargeted service), before the peer goes, so
	// the RSTs still have a chance to reach the client.
	killed := e.flows.killWhereAs(func(f *flow) bool { return !f.stillAllowed(s) }, AuditReasonPolicyChanged)
	if len(killed) > 0 {
		perDev := map[string]int{}
		for _, f := range killed {
			perDev[f.devName]++
		}
		for name, n := range perDev {
			e.cfg.logf("engine: closed %d live flow(s) of device %q: no longer authorized", n, name)
		}
	}

	// 4. Peers: remove revoked, add/update active.
	want := desiredPeers(s, v.PSKs)
	remove, upsert := peerDiff(e.peers, want)
	if len(remove)+len(upsert) > 0 {
		conf := buildPeerConfig(remove, upsert, want, s, v.PSKs)
		err := e.dev.IpcSetOperation(bytes.NewReader(conf))
		clear(conf)
		if err != nil {
			// Unknown partial state: keep removed peers as present and
			// force re-upsert next time. The snapshot already denies.
			next := make(map[keys.PublicKey]peerState, len(e.peers)+len(upsert))
			for k, p := range e.peers {
				next[k] = p
			}
			for _, k := range upsert {
				next[k] = peerState{}
			}
			e.peers = next
			errs = append(errs, fmt.Errorf("engine: update peers: %w", scrub(err)))
		} else {
			old := e.peers
			e.peers = want
			for _, k := range remove {
				e.cfg.logf("engine: peer removed: %s", peerSummaryOld(old, k))
			}
			for _, k := range upsert {
				e.cfg.logf("engine: peer configured: %s", peerSummary(s, k))
			}
		}
	}

	// 5. Service addresses that disappeared leave the NIC.
	for vip := range e.nicAddrs {
		if !s.vips[vip] {
			if err := e.stack.RemoveAddress(nicID, tcpip.AddrFrom4(vip.As4())); err != nil {
				errs = append(errs, fmt.Errorf("engine: remove address %s: %v", vip, err))
			}
			delete(e.nicAddrs, vip)
		}
	}

	e.rl.forgetKeys(func(dev, svc string) bool { return s.byID[dev] != nil && s.serviceIDs[svc] })
	e.dnsRL.forget(func(dev string) bool { return s.byID[dev] != nil })
	e.preferFallback.Clear() // targets may have changed; re-learn on the next refusal
	return errors.Join(errs...)
}

func peerSummaryOld(old map[keys.PublicKey]peerState, k keys.PublicKey) string {
	if p, ok := old[k]; ok && p.ip.IsValid() {
		return p.ip.String()
	}
	return "peer " + k.String()[:8] + "..."
}

// Close stops the engine: closes all live flows, the WireGuard device
// (UDP socket) and the netstack. Safe to call more than once.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.syncMu.Lock()
		e.closed = true
		e.syncMu.Unlock()
		e.presence.clear()
		e.cancel()
		e.flows.closeAll()
		if e.dev != nil {
			e.dev.Close() // closes tun and bind
		} else if e.tun != nil {
			e.tun.Close()
		}
		if e.stack != nil {
			e.stack.Close()
			e.stack.Wait()
		}
		e.flows.wait()
	})
	return nil
}

// ListenPort returns the UDP port actually bound.
func (e *Engine) ListenPort() uint16 { return e.bind.BoundPort() }

// Running reports whether Close has begun. It does not assert reachability.
func (e *Engine) Running() bool {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	return !e.closed
}

// ServerIP returns the engine's tunnel address (DNS server for clients).
func (e *Engine) ServerIP() netip.Addr { return e.serverIP }

// PeerCount returns the number of configured WireGuard peers.
func (e *Engine) PeerCount() int {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	return len(e.peers)
}

// FlowCount returns the number of live flows of device id ("" = all).
func (e *Engine) FlowCount(deviceID string) int { return e.flows.count(deviceID) }

// DNSUpstream returns the resolver in-tunnel DNS forwards to (invalid if
// disabled).
func (e *Engine) DNSUpstream() netip.AddrPort { return e.dns }

// denyLimiter keeps logging to one line per key per interval (default a
// minute; used for denied flows per (src, dst, port, proto) and for
// flow-cap warnings per device), so a client cannot flood the log.
type denyLimiter struct {
	mu    sync.Mutex
	every time.Duration
	last  map[string]time.Time
}

func (d *denyLimiter) allow(key string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.last == nil || len(d.last) > 4096 {
		d.last = map[string]time.Time{}
	}
	every := d.every
	if every <= 0 {
		every = time.Minute
	}
	if t, ok := d.last[key]; ok && now.Sub(t) < every {
		return false
	}
	d.last[key] = now
	return true
}

// restartSettings keeps the settings that are fixed when the engine starts.
func restartSettings(s store.Settings) store.Settings {
	return store.Settings{ListenPort: s.ListenPort, MTU: s.MTU, DeviceCIDR: s.DeviceCIDR, ServiceCIDR: s.ServiceCIDR, RelayMode: s.RelayMode, RelayListen: s.RelayListen, RelayURL: s.RelayURL, RelaySPKISHA256: s.RelaySPKISHA256}
}

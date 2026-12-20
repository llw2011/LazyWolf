package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/lock"
	"lazywolf/internal/relay"
	"lazywolf/internal/store"
	"lazywolf/internal/tunnel"
	"lazywolf/internal/wgnet"
)

// RunOptions configure a client tunnel.
type RunOptions struct {
	// Extra forwards (-L) opened in addition to the profile's own.
	Extra []Forward
	// AutoForwards are session-only listeners chosen by the OS. Every
	// Listen must be 127.0.0.1:0; persisted forwards and Extra remain strict.
	// Snapshot and ForwardStats expose their actual bound ports.
	AutoForwards []Forward
	// HTTPServices opts selected TCP virtual targets into a loopback HTTP
	// proxy. It maps the browser's local origin to the virtual service origin;
	// it never changes stored profiles or handles HTTPS/TLS interception.
	HTTPServices []netip.AddrPort
	// AllowLAN lets forwards listen on non-loopback IPv4 addresses.
	AllowLAN bool
	// DNS resolves endpoint host names (ip:port); invalid = system resolver.
	DNS netip.AddrPort
	// BindAddr is the local UDP address; invalid = 0.0.0.0 (tests use
	// 127.0.0.1). The port is always ephemeral.
	BindAddr netip.Addr
	// Logf receives log lines (never key material); nil discards them.
	Logf    func(format string, args ...any)
	Verbose bool // also log wireguard-go's verbose lines
	// OnStatus receives coalesced, non-secret state changes outside resource
	// locks. It should return promptly and may call Close. A callback already
	// in progress may finish after Close; consumers should discard stale runs.
	OnStatus func(LiveStatus)
	// OnDeviceUnauthorized signals an explicit refusal from the pinned
	// catalog after startup. Runs inside the watch: schedule Close on the
	// owning session's worker, never wait for it here.
	OnDeviceUnauthorized func()

	// PathForce is the acceptance switch (direct|relay-udp|relay-tls).
	PathForce string
	// Enhanced enables authorized app routes (console connect_path=enhanced).
	Enhanced bool
	// DisableInboundBridge isolates clients which must not export host services.
	DisableInboundBridge bool
	// Peers is for non-catalog fixtures only. A real client learns eligible
	// peers from the authenticated stream after both devices subscribe.
	Peers         []devicecatalog.Peer
	launchCatalog *devicecatalog.Reply
	// The SCM host serves the interactive controller until cancellation.
	ManagedWindows func(context.Context, *Tunnel)
	// ManagedRecheck waits for local requests and calls the supplied
	// function serially. The controller cannot choose a profile or target.
	ManagedRecheck func(context.Context, func() error)
	windowToken    func(string) ([32]byte, error)
	serviceDir     string // trusted installation directory, only set by tryServiceTunnel
	// Relay holds TLS relay dial settings when PathForce is relay-tls
	// or when the profile carries a relay object / enhanced ladder.
	Relay RelayDial

	StatusDelay      time.Duration // status.json coalescing (default 1s)
	DialTimeout      time.Duration // connect through the tunnel (default 10s)
	HalfCloseTimeout time.Duration // idle limit after one side closed (default 2m)
	UDPIdleTimeout   time.Duration // a UDP session without datagrams either way ends (default 60s)
	MaxUDPSessions   int           // live UDP sessions per forward (default 256)

	// Tests only: backoff schedule, network-change debounce, clock.
	backoff      []time.Duration
	netDebounce  time.Duration
	clk          tunnel.Clock
	wrapBind     func(conn.Bind) conn.Bind
	bridgeTarget func(uint16) (uint16, func() bool)
}

const (
	defaultDialTimeout = 10 * time.Second
	defaultHalfClose   = 2 * time.Minute
	failLogEvery       = time.Minute
	clientNIC          = tcpip.NICID(1)
)

// Tunnel is a running client: the tunnel core (internal/tunnel: device,
// handshake detection, endpoint choice) over a gVisor netstack, with the
// TCP/UDP loopback forwards dialing through it, IP Helper network
// notifications and status.json as the Windows adapters.
type Tunnel struct {
	opt     RunOptions
	profile *Profile
	self    netip.Addr // own tunnel IP
	hasUDP  bool       // some forward is UDP: the netstack takes UDP too
	started time.Time

	core     atomic.Pointer[tunnel.Tunnel] // set once Start returns; the status timer may read it earlier
	tun      *wgnet.NetTun
	tunGiven bool // tun handed to tunnel.Start, which closes it
	stack    *stack.Stack
	bind     *wgnet.UDPBind

	ctx        context.Context
	cancel     context.CancelFunc
	fwds       []*forwarder
	launch     launchSet
	inboundLns []net.Listener
	access     appAccess
	wg         sync.WaitGroup

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool

	status        *statusWriter
	mesh          *meshController
	statusEvents  chan struct{}
	punchEvents   chan struct{}
	catalogCancel context.CancelFunc
	catalogRetry  chan struct{} // network/status event wakes a waiting catalog stream
	closeFolder   func()
	serviceChecks bool // advertised only after the Windows helper is listening
	punchMu       sync.Mutex
	punchOrigin   string
	punchPath     string
	punchDeviceID string
	punchPin      string
	punchToken    [32]byte
	punchHasToken bool
	punchLast     string
	punchLastAt   time.Time
	closeOnce     sync.Once
	closeErr      error
}

type forwarder struct {
	Forward
	lifetime context.Context // session-only desktop action, canceled on withdrawal
	http     bool
	ln       net.Listener // tcp
	udp      *udpRelay    // udp
	active   atomic.Int64 // tcp: open connections; udp: live sessions
	total    atomic.Uint64
	failed   atomic.Uint64
	// UDP only: datagrams dropped (session cap, oversize, write error)
	// and payload bytes relayed.
	dropped   atomic.Uint64
	bytesUp   atomic.Uint64
	bytesDown atomic.Uint64

	logMu    sync.Mutex
	lastLog  time.Time
	lastDrop time.Time
}

func (o *RunOptions) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// RunForwards returns the forwards a run opens: the profile's, then extra.
// Each is validated against p (allowLAN widens the listen check) and a
// protocol + listen address may appear once.
func (p *Profile) RunForwards(extra []Forward, allowLAN bool) ([]Forward, error) {
	all := append(slices.Clone(p.Forwards), extra...)
	var local []netip.Addr // this PC's addresses, read once if needed
	for i, f := range all {
		if err := p.CheckForward(f, allowLAN); err != nil {
			return nil, err
		}
		if a := f.Listen.Addr(); !a.IsLoopback() {
			if local == nil {
				var err error
				if local, err = localAddrs(); err != nil {
					return nil, fmt.Errorf("client: list local addresses: %v", err)
				}
			}
			if !slices.Contains(local, a) {
				return nil, fmt.Errorf("%w: forward %s: %s is not an address of this PC (-allow-lan needs a specific local interface address)", ErrProfile, f, a)
			}
		}
		if slices.ContainsFunc(all[:i], f.sameListen) {
			return nil, fmt.Errorf("%w: forward: %s %s is used twice", ErrProfile, f.Proto, f.Listen)
		}
	}
	if len(all) > MaxForwards {
		return nil, fmt.Errorf("%w: forward: at most %d forwards", ErrProfile, MaxForwards)
	}
	return all, nil
}

func (p *Profile) runAutoForwards(extra, auto []Forward, allowLAN bool) ([]Forward, error) {
	all, err := p.RunForwards(extra, allowLAN)
	if err != nil {
		return nil, err
	}
	if len(all)+len(auto) > MaxForwards {
		return nil, fmt.Errorf("%w: forward: at most %d forwards", ErrProfile, MaxForwards)
	}
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	for _, f := range auto {
		if f.Listen != loopback {
			return nil, fmt.Errorf("%w: automatic forward must listen on 127.0.0.1:0", ErrProfile)
		}
		check := f
		check.Listen = netip.AddrPortFrom(loopback.Addr(), 1)
		if err := p.CheckForward(check, false); err != nil {
			return nil, err
		}
		all = append(all, f)
	}
	return all, nil
}

// localAddrs lists this PC's interface IPv4 addresses (a variable for tests).
var localAddrs = func() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := []netip.Addr{}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// osNet is the Windows NetSource: IP Helper notifications and the
// interface address list.
type osNet struct{}

func (osNet) Watch(changed func()) (func(), error) { return startNetNotify(changed) }
func (osNet) Addrs() ([]netip.Addr, error)         { return localAddrs() }

// StartTunnel brings the tunnel up for p with keys s, using the first
// endpoint that resolves (from #1), and opens the forwards. Endpoint
// rotation, backoff and re-resolve then follow handshake and network
// events (internal/tunnel). statusDir receives status.json ("" = none).
// The caller zeroes s afterwards; the tunnel keeps no copy outside
// wireguard-go.
func StartTunnel(ctx context.Context, p *Profile, s *Secrets, statusDir string, opt RunOptions) (*Tunnel, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if s.PrivateKey.IsZero() {
		return nil, errors.New("client: no private key")
	}
	if len(p.Endpoints) == 0 {
		return nil, fmt.Errorf("client: profile %s has no endpoint: add one with  client endpoint add -name %s <host:port>", p.Name, p.Name)
	}
	fwds, err := p.runAutoForwards(opt.Extra, opt.AutoForwards, opt.AllowLAN)
	if err != nil {
		return nil, err
	}
	httpTargets, err := checkHTTPServices(fwds, opt.HTTPServices)
	if err != nil {
		return nil, err
	}
	if opt.DialTimeout <= 0 {
		opt.DialTimeout = defaultDialTimeout
	}
	if opt.HalfCloseTimeout <= 0 {
		opt.HalfCloseTimeout = defaultHalfClose
	}
	if opt.StatusDelay <= 0 {
		opt.StatusDelay = DefaultStatusDelay
	}
	if opt.UDPIdleTimeout <= 0 {
		opt.UDPIdleTimeout = UDPIdleTimeout
	}
	if opt.MaxUDPSessions <= 0 {
		opt.MaxUDPSessions = MaxUDPSessions
	}
	if opt.BindAddr.IsValid() && !opt.BindAddr.Is4() {
		return nil, fmt.Errorf("client: bind address must be IPv4 (%w)", ErrIPv6Endpoint)
	}
	// The desktop launcher has fetched its own catalog and enters here
	// without fetchConnectPlan. Honor explicit transport overrides.
	if opt.Enhanced && opt.PathForce == "" {
		opt.PathForce = enhancedHubPath(p)
	}
	if opt.launchCatalog != nil && statusDir != "" && p.CatalogVersion != 0 {
		opt.windowToken = func(service string) ([32]byte, error) {
			key, err := LoadSecrets(statusDir)
			if err != nil {
				return [32]byte{}, devicecatalog.ErrAuth
			}
			defer key.Zero()
			return devicecatalog.DeriveWindowToken(key.PresharedKey, p.ServerPublicKey, p.DeviceID, service)
		}
	}
	t := &Tunnel{
		opt:     opt,
		profile: p,
		self:    p.Address.Addr(),
		started: time.Now().UTC(),
		conns:   map[net.Conn]struct{}{},
		hasUDP:  opt.launchCatalog != nil || slices.ContainsFunc(fwds, func(f Forward) bool { return f.Proto == "udp" }),
	}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	// A core status change can arrive before the forward list is complete.
	// Hold delivery until startup has published all listener addresses.
	t.status = &statusWriter{dir: statusDir, delay: opt.StatusDelay, build: t.snapshot, observe: opt.OnStatus, paused: true}
	ok := false
	defer func() {
		if !ok {
			t.Close()
		}
	}()
	if err := t.buildStack(); err != nil {
		return nil, err
	}
	// Listeners are internal to gVisor. Nothing is exported to the host
	// until the authenticated control stream publishes a matching grant.
	if opt.Enhanced && !opt.DisableInboundBridge {
		resolve := inboundTarget
		if opt.bridgeTarget != nil {
			if opt.BindAddr != netip.MustParseAddr("127.0.0.1") {
				return nil, errors.New("client: test bridge requires an isolated loopback bind")
			}
			resolve = opt.bridgeTarget
		}
		t.startInboundBridge(resolve)
	}
	// Client hardening: no OnNewSource (that is the server's roaming
	// hook) and an ephemeral port.
	t.bind = &wgnet.UDPBind{Addr: opt.BindAddr}
	eps := p.Endpoints
	if opt.PathForce != tunnel.PathForceRelayTLS {
		// Keep relay:// markers in profile.json for M3; do not hand them
		// to epmanager as WireGuard peers (Resolve would skip them anyway).
		eps = directEndpoints(p.Endpoints)
		if len(eps) == 0 {
			return nil, fmt.Errorf("client: profile %s has no direct endpoint (only relay markers); add a host:port or use -path-force=relay-tls", p.Name)
		}
	}
	cfg := tunnel.Config{
		PrivateKey:          &s.PrivateKey,
		ServerPublicKey:     p.ServerPublicKey,
		AllowedIPs:          p.AllowedIPs,
		PersistentKeepalive: p.PersistentKeepalive,
		Endpoints:           eps,
		Resolve: func(ctx context.Context, ep string) (netip.AddrPort, error) {
			return ResolveEndpoint(ctx, ep, opt.DNS)
		},
		TUN:         t.tun,
		Bind:        t.bind,
		Net:         osNet{},
		Status:      t.initStatusSink(),
		Logf:        opt.Logf,
		Verbose:     opt.Verbose,
		Clock:       opt.clk,
		Backoff:     opt.backoff,
		NetDebounce: opt.netDebounce,
	}
	if s.HasPSK {
		cfg.PresharedKey = &s.PresharedKey
	}
	var pb *wgnet.PathBind
	if opt.Enhanced && opt.PathForce != tunnel.PathForceRelayTLS {
		pb, err = applyEnhancedPath(&cfg, t.bind, opt)
	} else {
		pb, err = applyPathForce(&cfg, t.bind, opt)
	}
	if err != nil {
		return nil, err
	}
	if opt.wrapBind != nil {
		if !opt.DisableInboundBridge || opt.BindAddr != netip.MustParseAddr("127.0.0.1") || cfg.Bind != t.bind {
			return nil, errors.New("client: test transport requires an isolated loopback bind")
		}
		cfg.Bind = opt.wrapBind(cfg.Bind)
	}
	t.tunGiven = true
	core, err := tunnel.Start(ctx, cfg)
	if err != nil {
		return nil, err
	}
	t.core.Store(core)
	if pb != nil {
		fillPathBindRaw(pb, t.bind)
	}
	st := core.State()
	opt.logf("client: profile %s, tunnel address %s, endpoint #%d/%d %s (%s), local UDP port %d",
		p.Name, t.self, st.Index, st.Count, st.Endpoint, st.Addr, t.bind.BoundPort())
	// A cached or legacy catalog is not proof of an active grant. Profiles
	// without a catalog (isolated mesh fixtures) supply peers directly.
	if opt.Enhanced && p.CatalogVersion == 0 {
		t.applyMeshPeers(opt.Peers)
	}
	t.startStatusWorkers()
	if opt.Enhanced {
		t.startPunchReport(p, s)
	}

	for _, f := range fwds {
		fw, err := t.bindForward(f, f.Proto == "tcp" && httpTargets[f.Target])
		if err != nil {
			return nil, fmt.Errorf("client: forward %s: %w", f, err)
		}
		t.fwds = append(t.fwds, fw)
		if !f.Listen.Addr().IsLoopback() {
			opt.logf("client: WARNING forward %s listens beyond loopback (-allow-lan): other machines can reach %s", f, f.Target)
		}
		opt.logf("client: forward %s %s -> %s listening", f.Proto, fw.Listen, f.Target)
	}
	for _, fw := range t.fwds {
		t.runForward(fw)
	}
	if opt.launchCatalog != nil {
		t.syncLaunch(*opt.launchCatalog)
		t.startFolderHelper(s, statusDir)
	}
	t.startCatalogWatch(p, s, opt)
	t.status.start()
	ok = true
	return t, nil
}

func (t *Tunnel) bindForward(f Forward, http bool) (*forwarder, error) {
	fw := &forwarder{Forward: f, http: http}
	if f.Proto == "udp" {
		pc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(f.Listen))
		if err != nil {
			return nil, err
		}
		wgnet.TuneUDPSocket(pc)
		fw.udp = newUDPRelay(t, fw, pc)
		fw.Listen = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	} else {
		ln, err := net.Listen("tcp4", f.Listen.String())
		if err != nil {
			return nil, err
		}
		fw.ln = ln
		fw.Listen = ln.Addr().(*net.TCPAddr).AddrPort()
	}
	return fw, nil
}

func (t *Tunnel) runForward(fw *forwarder) {
	t.wg.Add(1)
	if fw.udp != nil {
		go fw.udp.readLoop()
	} else {
		go t.acceptLoop(fw)
	}
}

func (t *Tunnel) buildStack() error {
	transports := []stack.TransportProtocolFactory{tcp.NewProtocol}
	if t.hasUDP {
		transports = append(transports, udp.NewProtocol)
	}
	t.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: transports,
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := t.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fmt.Errorf("client: enable TCP SACK: %v", err)
	}
	t.tun = wgnet.NewNetTun(t.profile.MTU)
	// Only packets for this device's own tunnel IP enter the netstack. No
	// promiscuous mode, no spoofing: the client never answers for other
	// addresses and never sends from one.
	self := t.self
	// Only TCP (and UDP, if a forward is UDP) to our own address reaches
	// the stack (no other protocol is registered; this drops the rest
	// before gVisor parses it).
	hasUDP := t.hasUDP
	t.tun.Accept = func(dst netip.Addr, proto uint8) bool {
		return dst == self && (proto == uint8(tcp.ProtocolNumber) || hasUDP && proto == uint8(udp.ProtocolNumber))
	}
	if err := t.stack.CreateNIC(clientNIC, t.tun.LinkEndpoint()); err != nil {
		return fmt.Errorf("client: create NIC: %v", err)
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(self.As4()).WithPrefix(),
	}
	if err := t.stack.AddProtocolAddress(clientNIC, pa, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("client: add address %s: %v", self, err)
	}
	// Routes only for AllowedIPs: anything else has no route at all.
	var routes []tcpip.Route
	for _, a := range t.profile.AllowedIPs {
		sub, err := tcpip.NewSubnet(tcpip.AddrFrom4(a.Addr().As4()), tcpip.MaskFromBytes(net.CIDRMask(a.Bits(), 32)))
		if err != nil {
			return fmt.Errorf("client: route %s: %v", a, err)
		}
		routes = append(routes, tcpip.Route{Destination: sub, NIC: clientNIC})
	}
	t.stack.SetRouteTable(routes)
	return nil
}

// sinkFunc adapts a function to tunnel.StatusSink.
type sinkFunc func()

func (f sinkFunc) Changed() { f() }

// WireGuard can signal during Start, including while holding its own locks.
// Publish all queues first, and leave them open for late calls during Close.
func (t *Tunnel) initStatusSink() sinkFunc {
	t.statusEvents = make(chan struct{}, 1)
	t.catalogRetry = make(chan struct{}, 1)
	if t.opt.Enhanced {
		t.meshInit()
		t.punchEvents = make(chan struct{}, 1)
	}
	return func() {
		if t.ctx.Err() != nil {
			return
		}
		select {
		case t.statusEvents <- struct{}{}:
		default:
		}
		select {
		case t.punchEvents <- struct{}{}:
		default:
		}
		select {
		case t.catalogRetry <- struct{}{}:
		default:
		}
	}
}

// Start only after the core and initial peers are published. A slow HTTPS
// report must never delay a handshake check or a local status update.
func (t *Tunnel) startStatusWorkers() {
	t.watchStatusEvents(t.statusEvents, func() {
		t.status.changed()
		t.onMeshEvent()
	})
	if t.punchEvents != nil {
		t.watchStatusEvents(t.punchEvents, t.reportPunchEndpointsCached)
	}
}

func (t *Tunnel) watchStatusEvents(events <-chan struct{}, handle func()) {
	t.wg.Go(func() {
		for {
			select {
			case <-t.ctx.Done():
				return
			case <-events:
				if t.ctx.Err() != nil {
					return
				}
				handle()
			}
		}
	})
}

func (t *Tunnel) snapshot() LiveStatus {
	var es tunnel.State
	if c := t.core.Load(); c != nil {
		es = c.State()
	}
	s := LiveStatus{
		Schema:           LiveSchema,
		PID:              os.Getpid(),
		Started:          t.started,
		Endpoint:         es.Endpoint,
		EndpointAddr:     es.Addr.String(),
		EndpointIndex:    es.Index,
		EndpointCount:    es.Count,
		EndpointError:    es.Err,
		BackoffStep:      es.Step,
		NextAttempt:      es.Next,
		NextBackoff:      es.NextWait.String(),
		NoNetwork:        es.NoNetwork,
		Connected:        es.Connected,
		GaveUp:           es.GaveUp,
		LastHandshake:    es.LastHandshake,
		HandshakeRetries: es.Retries,
	}
	if !s.NextAttempt.IsZero() {
		s.NextAttempt = s.NextAttempt.UTC()
	}
	if t.bind != nil {
		s.LocalPort = t.bind.BoundPort()
	}
	s.Forwards, s.Launch = t.desktopStats()
	return s
}

// Snapshot returns the current non-secret state after StartTunnel succeeds.
// Counters and the core's state are independently synchronized; the returned
// slices belong to the caller.
func (t *Tunnel) Snapshot() LiveStatus {
	s := t.snapshot()
	s.Updated = time.Now().UTC()
	return s
}

// ForwardStats returns the per-forward counters and actual listener addresses.
func (t *Tunnel) ForwardStats() []ForwardStatus {
	out, _ := t.desktopStats()
	return out
}

func (t *Tunnel) desktopStats() ([]ForwardStatus, []LaunchService) {
	listeners, launch := t.launch.snapshot(t.fwds)
	out := make([]ForwardStatus, 0, len(listeners))
	for _, f := range listeners {
		out = append(out, ForwardStatus{
			Proto: f.Proto, Listen: f.Listen.String(), Target: f.Target.String(),
			Active: f.active.Load(), Total: f.total.Load(), Failed: f.failed.Load(),
			Dropped: f.dropped.Load(), BytesUp: f.bytesUp.Load(), BytesDown: f.bytesDown.Load(),
		})
	}
	return out, launch
}

// Connected reports whether a handshake response arrived and no retry
// line followed it.
func (t *Tunnel) Connected() bool { return t.core.Load().Connected() }

// State is the tunnel core's snapshot.
func (t *Tunnel) State() tunnel.State { return t.core.Load().State() }

// LocalPort is the bound UDP port.
func (t *Tunnel) LocalPort() uint16 { return t.bind.BoundPort() }

// ListenAddrs returns the forwards' actual listen addresses (tests use port 0).
func (t *Tunnel) ListenAddrs() []netip.AddrPort {
	var out []netip.AddrPort
	listeners, _ := t.launch.snapshot(t.fwds)
	for _, f := range listeners {
		if f.udp != nil {
			out = append(out, f.udp.pc.LocalAddr().(*net.UDPAddr).AddrPort())
		} else {
			out = append(out, f.ln.Addr().(*net.TCPAddr).AddrPort())
		}
	}
	return out
}

// track registers c for shutdown; false (c closed) once the tunnel closes.
func (t *Tunnel) track(c net.Conn) bool {
	t.connMu.Lock()
	defer t.connMu.Unlock()
	if t.closed {
		c.Close()
		return false
	}
	t.conns[c] = struct{}{}
	return true
}

func (t *Tunnel) untrack(c net.Conn) {
	t.connMu.Lock()
	delete(t.conns, c)
	t.connMu.Unlock()
	c.Close()
}

func (t *Tunnel) acceptLoop(fw *forwarder) {
	defer t.wg.Done()
	for {
		c, err := fw.ln.Accept()
		if err != nil {
			if t.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			t.opt.logf("client: forward %s: accept: %v", fw.Listen, err)
			return
		}
		if !t.track(c) {
			return
		}
		t.wg.Add(1)
		go t.serve(fw, c)
	}
}

func (t *Tunnel) serve(fw *forwarder, c net.Conn) {
	defer t.wg.Done()
	defer t.untrack(c)
	parent := t.ctx
	if fw.lifetime != nil {
		parent = fw.lifetime
		if parent.Err() != nil {
			return
		}
		stop := context.AfterFunc(parent, func() { _ = c.Close() })
		defer stop()
	}
	fw.active.Add(1)
	fw.total.Add(1)
	t.status.changed()
	defer func() {
		fw.active.Add(-1)
		t.status.changed()
	}()
	if fw.http {
		t.serveHTTPForward(fw, c)
		return
	}

	target, grant := t.access.resolve(fw.Target)
	if grant != nil {
		// Couple the direct flow to both listener lifetime and route lifetime.
		var cancelGrant context.CancelFunc
		parent, cancelGrant = context.WithCancel(parent)
		defer cancelGrant()
		stopGrant := context.AfterFunc(grant, cancelGrant)
		defer stopGrant()
		stopConn := context.AfterFunc(parent, func() { _ = c.Close() })
		defer stopConn()
	}
	ctx, cancel := context.WithTimeout(parent, t.opt.DialTimeout)
	r, err := gonet.DialContextTCP(ctx, t.stack, tcpip.FullAddress{
		NIC:  clientNIC,
		Addr: tcpip.AddrFrom4(target.Addr().As4()),
		Port: target.Port(),
	}, ipv4.ProtocolNumber)
	cancel()
	if err != nil {
		fw.failed.Add(1)
		if t.ctx.Err() == nil {
			fw.logFailure(t.opt.logf, err)
		}
		// Reset the local connection so the application sees a refusal
		// rather than a clean close.
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		return
	}
	if !t.track(r) {
		return
	}
	defer t.untrack(r)
	if fw.lifetime != nil || grant != nil {
		stop := context.AfterFunc(parent, func() { _ = r.Close() })
		defer stop()
	}
	pipe(c, r, t.opt.HalfCloseTimeout)
}

// logFailure logs at most one connect failure per forward per minute.
func (fw *forwarder) logFailure(logf func(string, ...any), err error) {
	if !fw.rateOK(&fw.lastLog) {
		return
	}
	logf("client: forward %s %s -> %s: cannot reach the target: %v (not granted to this device, service down, or tunnel not connected)", fw.Proto, fw.Listen, fw.Target, err)
}

// rateOK reports whether a log line guarded by *last may go out now (at
// most one per failLogEvery) and records it.
func (fw *forwarder) rateOK(last *time.Time) bool {
	fw.logMu.Lock()
	defer fw.logMu.Unlock()
	now := time.Now()
	if !last.IsZero() && now.Sub(*last) < failLogEvery {
		return false
	}
	*last = now
	return true
}

// pipe copies both ways. When one direction ends its write side is
// half-closed; the other direction then gets an idle deadline of idle,
// re-armed by each read (one-shot deadlines, no polling). Both
// connections are closed on return.
func pipe(a, b net.Conn, idle time.Duration) {
	var half atomic.Bool
	done := make(chan struct{}, 2)
	go copyHalf(b, a, &half, idle, done)
	go copyHalf(a, b, &half, idle, done)
	<-done
	half.Store(true)
	dl := time.Now().Add(idle)
	_ = a.SetDeadline(dl)
	_ = b.SetDeadline(dl)
	<-done
	a.Close()
	b.Close()
}

type closeWriter interface{ CloseWrite() error }

func copyHalf(dst, src net.Conn, half *atomic.Bool, idle time.Duration, done chan<- struct{}) {
	defer func() { done <- struct{}{} }()
	buf := make([]byte, 32<<10)
	for {
		if half.Load() {
			dl := time.Now().Add(idle)
			_ = src.SetDeadline(dl)
			_ = dst.SetDeadline(dl)
		}
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if cw, ok := dst.(closeWriter); ok {
		_ = cw.CloseWrite()
	} else {
		_ = dst.Close()
	}
}

// Close stops the forwards, closes live connections, the tunnel core
// (network notifications, timers, device: UDP socket and TUN) and the
// netstack, and removes status.json. Safe to call twice.
func (t *Tunnel) ListenTunnelTCP(port uint16) (net.Listener, error) {
	if t == nil || t.stack == nil || port == 0 {
		return nil, errors.New("client: tunnel is not listening")
	}
	return gonet.ListenTCP(t.stack, tcpip.FullAddress{
		NIC:  clientNIC,
		Addr: tcpip.AddrFrom4(t.self.As4()),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func (t *Tunnel) Close() error {
	t.closeOnce.Do(func() {
		if t.cancel != nil {
			t.cancel()
		}
		if t.catalogCancel != nil {
			t.catalogCancel()
			t.catalogCancel = nil
		}
		if t.closeFolder != nil {
			t.closeFolder()
			t.closeFolder = nil
		}
		t.punchMu.Lock()
		if t.punchHasToken {
			clear(t.punchToken[:])
			t.punchHasToken = false
		}
		t.punchMu.Unlock()
		if t.mesh != nil {
			t.mesh.close()
		}
		for _, ln := range t.inboundLns {
			_ = ln.Close()
		}
		t.inboundLns = nil
		t.launch.close()
		for _, f := range t.fwds {
			if f.udp != nil {
				f.udp.close() // socket and sessions; their goroutines are in t.wg
			} else {
				f.ln.Close()
			}
		}
		t.connMu.Lock()
		t.closed = true
		for c := range t.conns {
			c.Close()
		}
		t.connMu.Unlock()
		t.wg.Wait()
		if t.status != nil {
			t.status.close()
		}
		if c := t.core.Load(); c != nil {
			c.Close() // unwatch, timers, then the device: tun and bind
		} else if t.tun != nil && !t.tunGiven {
			t.tun.Close() // a failed tunnel.Start closed it already
		}
		if t.stack != nil {
			t.stack.Close()
			t.stack.Wait()
		}
	})
	return t.closeErr
}

// The service (including a blocking window bridge) and CLI run until the
// owner stops them or the authenticated catalog denies this credential.
// Never call Tunnel.Close from the watcher: Close joins that same worker.
func (o *RunOptions) untilRefusal(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(parent)
	notify := o.OnDeviceUnauthorized
	o.OnDeviceUnauthorized = sync.OnceFunc(func() {
		cancel(devicecatalog.ErrDeviceUnauthorized)
		if notify != nil {
			notify()
		}
	})
	return ctx, func() { cancel(nil) }
}

// Run is `client run`: it holds the profile's client.lock for its whole
// lifetime, loads profile.json and secrets.dpapi, starts the tunnel and
// blocks until ctx is cancelled, then shuts down cleanly.
func Run(ctx context.Context, dataDir, name string, opt RunOptions) error {
	dir, err := Dir(dataDir, name)
	if err != nil {
		return err
	}
	if _, err := Load(dataDir, name); err != nil {
		return err
	}
	l, err := lock.Acquire(filepath.Join(dir, LockFile))
	if err != nil {
		if errors.Is(err, lock.ErrHeld) {
			return fmt.Errorf("client: profile %q is already in use by another client run", name)
		}
		return err
	}
	defer l.Release()
	// Activation holds this same lock while publishing its ownership marker.
	if serviceManaged(dataDir, name) {
		return ErrServiceManaged
	}
	// Read again under the lock (a remove may have run in between).
	p, err := Load(dataDir, name)
	if err != nil {
		return err
	}
	s, err := LoadSecrets(dir)
	if err != nil {
		return err
	}
	ctx, cancel := opt.untilRefusal(ctx)
	defer cancel()
	// Keep the CLI's legacy direct fallback for unavailable catalogs only.
	plan, err := fetchConnectPlan(ctx, p, &s)
	if errors.Is(err, devicecatalog.ErrDeviceUnauthorized) {
		s.Zero()
		return err
	}
	t, err := startPlannedTunnel(ctx, p, &s, dir, opt, plan)
	s.Zero()
	if err != nil {
		return err
	}
	opt.logf("client: running (Ctrl+C to stop)")
	<-ctx.Done()
	opt.logf("client: stopping")
	err = t.Close()
	opt.logf("client: stopped")
	if errors.Is(context.Cause(ctx), devicecatalog.ErrDeviceUnauthorized) {
		return devicecatalog.ErrDeviceUnauthorized
	}
	return err
}

// A managed service runs from a sealed snapshot with no user profile
// directory. Its relay settings, if any, are already present in opt.
func startPlannedTunnel(ctx context.Context, p *Profile, s *Secrets, dir string, opt RunOptions, plan connectPlan) (*Tunnel, error) {
	if p.CatalogVersion != 0 {
		// A former IP shortcut must neither reopen a device port nor stop
		// the boot service when the administrator switches to direct mode.
		live := *p
		live.Forwards = listedForwards(p.Forwards, plan.Catalog)
		extra := listedForwards(opt.Extra, plan.Catalog)
		if len(extra) != len(opt.Extra) || len(live.Forwards) != len(p.Forwards) {
			if opt.launchCatalog == nil && len(extra) != len(opt.Extra) {
				return nil, fmt.Errorf("%w: use an authorized application's virtual address", ErrProfile)
			}
			opt.logf("client: inactive saved forwards skipped; only granted applications are available")
		}
		p, opt.Extra = &live, extra
	}
	if opt.PathForce == "" {
		opt.PathForce = plan.PathForce
	}
	if plan.Mode == store.ConnectPathEnhanced {
		opt.Enhanced = true
		p.AllowedIPs = WithDeviceRoutes(p.AllowedIPs, plan.DeviceCIDR)
	}
	needRelay := opt.PathForce == tunnel.PathForceRelayTLS || opt.Enhanced
	if dir != "" && needRelay && (opt.Relay.Addr == "" || opt.Relay.Pin.IsZero() || len(opt.Relay.Secret) != relay.SecretSize) {
		dial, err := LoadRelayDial(dir, p)
		if err != nil {
			if opt.PathForce == tunnel.PathForceRelayTLS {
				return nil, err
			}
			// Enhanced can still run direct-only when relay secret is absent.
		} else {
			clear(opt.Relay.Secret)
			opt.Relay = dial
			defer clear(opt.Relay.Secret)
		}
	}
	return StartTunnel(ctx, p, s, dir, opt)
}

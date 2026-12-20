// Package tunnel is the platform-neutral client tunnel core: the
// wireguard-go device and its UAPI configuration, handshake detection from
// wireguard-go's pinned verbose lines, and endpoint selection (backoff,
// rotation, re-resolve, network changes, "no network"; epmanager.go).
//
// Its only inputs are a tun.Device, a conn.Bind, a resolver, a NetSource,
// a StatusSink, a Clock and a log function: no file paths, no gVisor, no
// DPAPI, no Windows APIs (TestDependencies). The Windows client adds its
// gVisor netstack forwards, IP Helper notifications and status.json
// around it (internal/client); Android passes a VpnService TUN fd and its
// NetworkCallback addresses (docs/android-design.md).
package tunnel

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"lazywolf/internal/keys"
	"lazywolf/internal/wglog"
)

// StatusSink is told whenever State may have changed. Changed must not
// block (it runs on wireguard-go's and the timers' goroutines); a
// platform coalesces and reads State itself.
type StatusSink interface{ Changed() }

// Config is everything Start needs.
type Config struct {
	// Keys: read during Start, never kept by the tunnel (wireguard-go
	// holds its own copy); the caller zeroes them. PresharedKey nil =
	// none.
	PrivateKey      *keys.PrivateKey
	PresharedKey    *keys.PresharedKey
	ServerPublicKey keys.PublicKey

	AllowedIPs          []netip.Prefix
	PersistentKeepalive int // seconds, 0 = off

	// Endpoints are host:port, tried in order from #1. Resolve turns one
	// into an IPv4 address and port (the platform's resolver and checks).
	Endpoints []string
	Resolve   func(ctx context.Context, endpoint string) (netip.AddrPort, error)

	// TUN and Bind: Start takes ownership of both. They are closed by
	// Close. When Start fails it closes TUN; Bind is closed only if it
	// was already opened (the device came up, then a later step failed);
	// a Bind that was never opened needs no close.
	TUN  tun.Device
	Bind conn.Bind

	Net    NetSource  // network changes; nil = none (only handshake failures move endpoints)
	Status StatusSink // nil = none
	// InitialNetRevision is the versioned network snapshot used by an
	// externally pre-resolved endpoint. Nil uses the snapshot taken at Start.
	// Ignored for an unversioned NetSource.
	InitialNetRevision *uint64
	// RefreshMobileUDP reopens a mobile UDP transport after a physical
	// address transition. Desktop and TLS relay transports leave this off.
	RefreshMobileUDP bool
	// ResetMobileRelay drops an Android relay's old TLS connection and its
	// dial backoff without closing the bind, receive loop or VPN interface.
	// Set only with PathForceRelayTLS.
	ResetMobileRelay func()

	// Logf receives log lines (never key material); nil discards them.
	Logf    func(format string, args ...any)
	Verbose bool // also log wireguard-go's verbose lines

	// Defaults: real time, 10s 30s 1m 2m 4m 5m, 2s.
	Clock       Clock
	Backoff     []time.Duration
	NetDebounce time.Duration

	// PathForce selects an acceptance path (direct|relay-udp|relay-tls).
	PathForce string
	// RelayTLSHostPort is host:port for the relay TLS listener.
	RelayTLSHostPort string
}

// State is a snapshot of a running tunnel.
type State struct {
	// Endpoint in use: Index is 1-based in Endpoints.
	Index, Count int
	Endpoint     string
	Addr         netip.AddrPort
	Err          string // last resolve or IpcSet failure, "" after a success
	// Backoff: Step counts moves since the last handshake or network
	// change; Next is when the armed timer moves on (zero = not armed);
	// NextWait is the wait the next failure arms.
	Step     int
	Next     time.Time
	NextWait time.Duration
	// NoNetwork: the local IPv4 address set changed to empty; the backoff
	// is paused until an address returns or a handshake arrives.
	NoNetwork bool

	// Connected is set by a handshake response and cleared by a retry or
	// give-up line; GaveUp by give-up until the next retry or handshake.
	Connected     bool
	GaveUp        bool
	LastHandshake time.Time // UTC, zero = never
	Retries       int       // handshake retries since the last handshake
	// Path is direct / relay-udp / relay-tls / empty (ordinary endpoint).
	Path string
}

// Tunnel is a running tunnel core.
type Tunnel struct {
	logf    func(string, ...any)
	verbose bool
	status  StatusSink
	srvKey  keys.PublicKey
	ep      *epManager
	dev     *device.Device
	unwatch func()
	mesh    pathWatch
	mobile  *mobileTransport

	hsMu      sync.Mutex
	connected bool
	lastHS    time.Time
	retries   int
	gaveUp    bool // wireguard-go gave up; cleared by a retry or handshake

	closeOnce sync.Once
}

// Start resolves the first usable endpoint (from #1), brings the device
// up and starts watching cfg.Net. On error everything it was given is
// closed already.
func Start(ctx context.Context, cfg Config) (*Tunnel, error) {
	t, err := start(ctx, &cfg)
	if err != nil && cfg.TUN != nil && (t == nil || t.dev == nil) {
		cfg.TUN.Close()
	}
	if err != nil && t != nil {
		t.Close()
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

func start(ctx context.Context, cfg *Config) (*Tunnel, error) {
	switch {
	case cfg.TUN == nil || cfg.Bind == nil:
		return nil, errors.New("client: tunnel needs a TUN device and a bind")
	case cfg.PrivateKey == nil || cfg.PrivateKey.IsZero():
		return nil, errors.New("client: no private key")
	case cfg.ServerPublicKey.IsZero():
		return nil, errors.New("client: no server public key")
	case len(cfg.Endpoints) == 0:
		return nil, errors.New("client: no endpoint")
	case cfg.Resolve == nil:
		return nil, errors.New("client: no endpoint resolver")
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	t := &Tunnel{logf: logf, verbose: cfg.Verbose, status: cfg.Status, srvKey: cfg.ServerPublicKey}
	t.ep = newEPManager(slices.Clone(cfg.Endpoints), cfg.Clock, cfg.Backoff, cfg.NetDebounce)
	t.ep.logf = logf
	if cfg.Verbose {
		t.ep.vlogf = logf
	}
	t.ep.resolve = cfg.Resolve
	if cfg.Net != nil {
		t.ep.addrs = cfg.Net.Addrs
		if source, ok := cfg.Net.(VersionedNetSource); ok {
			t.ep.snapshot = source.Snapshot
			t.ep.initialRevision = cfg.InitialNetRevision
		}
	}
	epAddr, err := t.ep.start(ctx)
	if err != nil {
		return t, err
	}
	// Wired before the device exists: its log lines drive t.ep. apply and
	// nudge run only from t.ep's timers, after the device is up.
	t.ep.apply = t.setEndpoint
	t.ep.nudge = t.nudge
	t.ep.changed = t.changed
	t.mesh.init(t)
	if b, ok := cfg.Bind.(interface{ SetRelayReconnect(func(func() bool)) }); ok {
		b.SetRelayReconnect(t.relayReconnected)
	}
	if source, ok := cfg.Net.(*PushNet); ok {
		switch {
		case cfg.PathForce == PathForceRelayTLS && cfg.ResetMobileRelay != nil:
			t.mobile = newMobileTransport(t, source, cfg.ResetMobileRelay)
		case cfg.RefreshMobileUDP && (cfg.PathForce == "" || cfg.PathForce == PathForceDirect):
			t.mobile = newMobileTransport(t, source, nil)
		}
	}
	t.dev = device.NewDevice(&watchedTUN{Device: cfg.TUN, watch: &t.mesh}, cfg.Bind, t.newLogger())
	conf := ipcConfig(cfg, endpointForIpc(t.ep.currentEndpoint(), epAddr))
	err = t.dev.IpcSetOperation(bytes.NewReader(conf))
	clear(conf)
	if err != nil {
		return t, fmt.Errorf("client: configure device: %s", wglog.ScrubKeys(err.Error()))
	}
	t.mesh.server.Store(t.dev.LookupPeer(device.NoisePublicKey(t.srvKey)))
	if err := t.dev.Up(); err != nil {
		if isTransientUDPListenError(cfg.Bind, err) {
			return t, ErrTransientUDPListen
		}
		return t, fmt.Errorf("client: open UDP socket: %s", wglog.ScrubKeys(err.Error()))
	}
	if cfg.Net != nil {
		changed := t.ep.netChange
		if t.mobile != nil {
			changed = func() {
				t.mobile.network()
				t.ep.netChange()
			}
		}
		if stop, err := cfg.Net.Watch(changed); err != nil {
			logf("client: WARNING no network-change notifications (%v); endpoints move only on handshake failures", err)
		} else {
			t.unwatch = stop
			// Changes between the address snapshot (ep.start) and Watch
			// had no watcher: re-check once. If nothing changed this is a
			// verbose "unchanged" line only.
			changed()
		}
	}
	return t, nil
}

func (t *Tunnel) changed() {
	if t.status != nil {
		t.status.Changed()
	}
}

// ipcConfig is the wireguard-go configuration; the caller clears it.
//
// Best effort against stray key copies: b is sized up front so append
// never grows it (growth would leave an unzeroed copy behind), and the
// key lines are hex-encoded straight into b (fmt would format them in its
// pooled buffer). wireguard-go still reads the text with a bufio.Scanner
// and takes string copies (Text()) that we cannot zero.
func ipcConfig(c *Config, ep string) []byte {
	b := make([]byte, 0, ipcCap(len(c.AllowedIPs)))
	b = append(b, "private_key="...)
	b = hex.AppendEncode(b, c.PrivateKey[:])
	b = append(b, "\nlisten_port=0\nreplace_peers=true\npublic_key="...)
	b = hex.AppendEncode(b, c.ServerPublicKey[:])
	b = append(b, '\n')
	if c.PresharedKey != nil {
		b = append(b, "preshared_key="...)
		b = hex.AppendEncode(b, c.PresharedKey[:])
		b = append(b, '\n')
	}
	b = fmt.Appendf(b, "endpoint=%s\npersistent_keepalive_interval=%d\nreplace_allowed_ips=true\n", ep, c.PersistentKeepalive)
	for _, a := range c.AllowedIPs {
		b = fmt.Appendf(b, "allowed_ip=%s\n", a)
	}
	return b
}

// ipcCap bounds the UAPI config text: about 400 bytes of keys and fixed
// keys (an endpoint is at most 21 bytes, IPv4 only) plus at most 30 per
// allowed_ip line, with headroom.
func ipcCap(allowedIPs int) int { return 512 + 64*allowedIPs }

// setEndpoint points the server peer at ap. The UAPI text holds only the
// server's public key (to select the peer, update_only so no peer is
// created) and the endpoint: no private or preshared key.
func (t *Tunnel) setEndpoint(ap netip.AddrPort) error {
	// switchTo commits idx only after apply succeeds, so currentEndpoint()
	// is still the previous endpoint here. Using it kept relay-tls:// on
	// the server peer when rotating back to direct UDP, and wrote the
	// relay's host:port as a UDP endpoint when rotating onto relay-tls.
	raw := t.ep.currentEndpoint()
	if t.ep.applyingRaw != "" {
		raw = t.ep.applyingRaw
	}
	ep := endpointForIpc(raw, ap)
	conf := "public_key=" + hex.EncodeToString(t.srvKey[:]) + "\nupdate_only=true\nendpoint=" + ep + "\n"
	if err := t.dev.IpcSet(conf); err != nil {
		return fmt.Errorf("%s", wglog.ScrubKeys(err.Error()))
	}
	return nil
}

// endpointForIpc returns the UAPI endpoint= value. relay-tls:// markers
// must reach Bind.ParseEndpoint unchanged; ordinary endpoints use the
// resolved AddrPort.
func endpointForIpc(raw string, ap netip.AddrPort) string {
	if IsRelayTLSEndpoint(raw) {
		return raw
	}
	return ap.String()
}

// nudge prompts a handshake now (after a network change): a keepalive
// with no current session makes wireguard-go initiate one.
func (t *Tunnel) nudge() {
	if peer := t.dev.LookupPeer(device.NoisePublicKey(t.srvKey)); peer != nil {
		peer.SendKeepalive()
	}
}

// The home may have restarted with the same long-term identity but without
// the old WireGuard session. Revalidate once on the first transport packet
// after TLS reauthentication. Send runs under WireGuard's network read lock:
// never re-enter the device synchronously from that stack.
func (t *Tunnel) relayReconnected(current func() bool) {
	if !t.ep.enter() {
		return
	}
	go func() {
		defer t.ep.running.Done()
		t.ep.opMu.Lock()
		defer t.ep.opMu.Unlock()
		peer := t.mesh.server.Load()
		if peer == nil || t.ep.ctx.Err() != nil || !IsRelayTLSEndpoint(t.ep.currentEndpoint()) || !current() {
			return
		}
		t.hsMu.Lock()
		if !t.connected || t.mobile != nil && (t.mobile.closed || t.mobile.blocked) {
			t.hsMu.Unlock()
			return
		}
		t.connected = false
		t.hsMu.Unlock()
		t.changed()
		// Retiring the old keypairs also clears the initiation cooldown.
		// WireGuard owns any retry. Do not replay the original packet.
		peer.ExpireCurrentKeypairs()
		_ = peer.SendHandshakeInitiation(false)
	}()
}

// Format strings of wireguard-go's verbose lines (pinned version) the
// client reacts to. Matched on the format, not the formatted line;
// TestWireGuardLogFormatsPinned checks each is verbatim in the module
// source (wgFormatSources), so an upgrade that rewords one fails the build.
const (
	wgFmtHandshakeResponse = "%v - Received handshake response"
	wgFmtHandshakeRetry    = "%s - Handshake did not complete after %d seconds, retrying (try %d)"
	wgFmtHandshakeGiveUp   = "%s - Handshake did not complete after %d attempts, giving up"
	wgFmtKeepaliveRecv     = "%v - Receiving keepalive packet"
	wgFmtHubRouteConflict  = "IPv4 packet with disallowed source address from %v"
)

// wgFormatSources maps each matched format to its file in the module.
var wgFormatSources = map[string]string{
	wgFmtHandshakeResponse: "device/receive.go",
	wgFmtHandshakeRetry:    "device/timers.go",
	wgFmtHandshakeGiveUp:   "device/timers.go",
	wgFmtKeepaliveRecv:     "device/receive.go",
	wgFmtHubRouteConflict:  "device/receive.go",
}

// newLogger routes wireguard-go's log through logf (keys scrubbed) and
// watches the verbose lines for handshake events: the only source of
// connection state, so nothing polls the device.
func (t *Tunnel) newLogger() *device.Logger {
	base := wglog.NewLogger(t.logf, t.verbose)
	verbose := base.Verbosef
	return &device.Logger{
		Errorf: base.Errorf,
		Verbosef: func(format string, args ...any) {
			t.observe(format, args...)
			verbose(format, args...)
		},
	}
}

// serverPeerLogLabel matches wireguard-go peer.String for the server
// public key: peer(XXXX…YYYY) with the same base64 abbreviation.
func serverPeerLogLabel(pub keys.PublicKey) string {
	if pub.IsZero() {
		return ""
	}
	b64 := pub.String()
	if len(b64) < 43 {
		return ""
	}
	return "peer(" + b64[:4] + "…" + b64[39:43] + ")"
}

func (t *Tunnel) isServerPeerLog(args []any) bool {
	label := serverPeerLogLabel(t.srvKey)
	if label == "" {
		// Tests construct a Tunnel without srvKey; keep old behavior.
		return true
	}
	if len(args) == 0 {
		return false
	}
	return fmt.Sprint(args[0]) == label
}

// observe reacts to wireguard-go's verbose lines: a handshake response
// resets the backoff; a retry or give-up line arms it (epManager.failure
// ignores lines while it is armed or while there is no network).
// Mesh peer handshake lines use the same format strings; only the server
// peer may move the hub endpoint or clear connected.
func (t *Tunnel) observe(format string, args ...any) {
	switch format {
	case wgFmtHubRouteConflict:
		// An authenticated hub packet can arrive while we still have a
		// more specific direct route. It is a hint, never proof of failure.
		if server := t.mesh.server.Load(); server != nil && len(args) > 0 && args[0] == server {
			t.mesh.hubConflict()
		}
		return
	case wgFmtKeepaliveRecv:
		// Responder side often completes a mesh handshake by receiving
		// keepalive, not a "handshake response" line. Notify mesh promote.
		t.changed()
		return
	case wgFmtHandshakeResponse, wgFmtHandshakeRetry, wgFmtHandshakeGiveUp:
		if !t.isServerPeerLog(args) {
			// Still notify listeners so mesh demote/promote can run.
			t.changed()
			return
		}
	default:
		return
	}
	switch format {
	case wgFmtHandshakeResponse:
		t.hsMu.Lock()
		if t.mobile != nil && t.mobile.blocked {
			t.hsMu.Unlock()
			return
		}
		if t.mobile != nil {
			t.mobile.stopLocked()
		}
		was := t.connected
		t.connected = true
		t.lastHS = t.ep.clk.Now().UTC()
		t.retries = 0
		t.gaveUp = false
		t.hsMu.Unlock()
		t.ep.handshake()
		if !was {
			t.logf("client: handshake with %s", t.epString())
		}
		t.changed()
	case wgFmtHandshakeRetry:
		t.hsMu.Lock()
		was := t.connected
		t.connected = false
		t.retries++
		t.gaveUp = false
		n := t.retries
		t.hsMu.Unlock()
		if was || n == 1 {
			t.logf("client: no handshake response from %s, wireguard-go retrying", t.epString())
		}
		t.ep.failure()
		t.changed()
	case wgFmtHandshakeGiveUp:
		t.hsMu.Lock()
		t.connected = false
		t.gaveUp = true
		t.hsMu.Unlock()
		t.logf("client: no handshake with %s; wireguard-go gave up for now (it retries on the next traffic or keepalive; the endpoint moves at the next backoff step)", t.epString())
		t.ep.failure()
		t.changed()
	}
}

func (t *Tunnel) epString() string {
	s := t.ep.state()
	return fmt.Sprintf("%s (%s)", s.Endpoint, s.Addr)
}

// State returns a snapshot.
func (t *Tunnel) State() State {
	s := t.ep.state()
	t.hsMu.Lock()
	s.Connected, s.GaveUp, s.LastHandshake, s.Retries = t.connected, t.gaveUp, t.lastHS, t.retries
	if t.mobile != nil {
		// Android's physical network snapshot is immediate. The endpoint
		// manager's debounced observation can lag both loss and recovery.
		s.NoNetwork = len(t.mobile.addrs) == 0
	}
	t.hsMu.Unlock()
	if IsRelayTLSEndpoint(s.Endpoint) {
		s.Path = PathForceRelayTLS
	}
	return s
}

// Connected reports whether a handshake response arrived and no retry
// line followed it.
func (t *Tunnel) Connected() bool {
	t.hsMu.Lock()
	defer t.hsMu.Unlock()
	return t.connected
}

// Close stops network notifications, disarms the timers and waits for a
// switch in progress (so nothing touches the device while it closes),
// then closes the device: its TUN and bind. Only the first call acts.
func (t *Tunnel) Close() {
	t.closeOnce.Do(func() {
		if t.unwatch != nil {
			t.unwatch()
		}
		if t.mobile != nil {
			t.mobile.close()
		}
		t.ep.close()
		t.mesh.close()
		if t.dev != nil {
			t.dev.Close()
		}
	})
}

// ListenPort returns the UDP port the bind opened, as reported by wireguard-go.
func (t *Tunnel) ListenPort() uint16 {
	if t == nil || t.dev == nil {
		return 0
	}
	conf, err := t.dev.IpcGet()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(conf, "\n") {
		if !strings.HasPrefix(line, "listen_port=") {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(line, "listen_port="), 10, 16)
		if err != nil {
			return 0
		}
		return uint16(n)
	}
	return 0
}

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

	// Logf receives log lines (never key material); nil discards them.
	Logf    func(format string, args ...any)
	Verbose bool // also log wireguard-go's verbose lines

	// Defaults: real time, 10s 30s 1m 2m 4m 5m, 2s.
	Clock       Clock
	Backoff     []time.Duration
	NetDebounce time.Duration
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
	t.dev = device.NewDevice(cfg.TUN, cfg.Bind, t.newLogger())
	conf := ipcConfig(cfg, epAddr)
	err = t.dev.IpcSetOperation(bytes.NewReader(conf))
	clear(conf)
	if err != nil {
		return t, fmt.Errorf("client: configure device: %s", wglog.ScrubKeys(err.Error()))
	}
	if err := t.dev.Up(); err != nil {
		if isTransientUDPListenError(cfg.Bind, err) {
			return t, ErrTransientUDPListen
		}
		return t, fmt.Errorf("client: open UDP socket: %s", wglog.ScrubKeys(err.Error()))
	}
	if cfg.Net != nil {
		if stop, err := cfg.Net.Watch(t.ep.netChange); err != nil {
			logf("client: WARNING no network-change notifications (%v); endpoints move only on handshake failures", err)
		} else {
			t.unwatch = stop
			// Changes between the address snapshot (ep.start) and Watch
			// had no watcher: re-check once. If nothing changed this is a
			// verbose "unchanged" line only.
			t.ep.netChange()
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
func ipcConfig(c *Config, ep netip.AddrPort) []byte {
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
	conf := "public_key=" + hex.EncodeToString(t.srvKey[:]) + "\nupdate_only=true\nendpoint=" + ap.String() + "\n"
	if err := t.dev.IpcSet(conf); err != nil {
		return fmt.Errorf("%s", wglog.ScrubKeys(err.Error()))
	}
	return nil
}

// nudge prompts a handshake now (after a network change): a keepalive
// with no current session makes wireguard-go initiate one.
func (t *Tunnel) nudge() {
	if peer := t.dev.LookupPeer(device.NoisePublicKey(t.srvKey)); peer != nil {
		peer.SendKeepalive()
	}
}

// Format strings of wireguard-go's verbose lines (pinned version) the
// client reacts to. Matched on the format, not the formatted line;
// TestWireGuardLogFormatsPinned checks each is verbatim in the module
// source (wgFormatSources), so an upgrade that rewords one fails the build.
const (
	wgFmtHandshakeResponse = "%v - Received handshake response"
	wgFmtHandshakeRetry    = "%s - Handshake did not complete after %d seconds, retrying (try %d)"
	wgFmtHandshakeGiveUp   = "%s - Handshake did not complete after %d attempts, giving up"
)

// wgFormatSources maps each matched format to its file in the module.
var wgFormatSources = map[string]string{
	wgFmtHandshakeResponse: "device/receive.go",
	wgFmtHandshakeRetry:    "device/timers.go",
	wgFmtHandshakeGiveUp:   "device/timers.go",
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
			t.observe(format)
			verbose(format, args...)
		},
	}
}

// observe reacts to wireguard-go's verbose lines: a handshake response
// resets the backoff; a retry or give-up line arms it (epManager.failure
// ignores lines while it is armed or while there is no network).
func (t *Tunnel) observe(format string) {
	switch format {
	case wgFmtHandshakeResponse:
		t.hsMu.Lock()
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
	t.hsMu.Unlock()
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
		t.ep.close()
		if t.dev != nil {
			t.dev.Close()
		}
	})
}

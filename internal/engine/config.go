package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

// Config holds the engine's start-time parameters. Settings changes in the
// store (port, MTU, ranges) take effect on the next start.
type Config struct {
	// ListenAddr is the IPv4 address the WireGuard UDP socket binds to.
	// The zero value binds all IPv4 addresses (0.0.0.0).
	ListenAddr netip.Addr
	// ListenPort is the WireGuard UDP port; 0 picks a free port (tests).
	ListenPort  uint16
	MTU         int
	DeviceCIDR  netip.Prefix
	ServiceCIDR netip.Prefix

	// Relay* are snapshotted at start for console pending-restart
	// detection. cmd/lazywolf run opens the embedded relay from the same settings.
	RelayMode       string
	RelayListen     string
	RelayURL        string
	RelaySPKISHA256 string

	// PrivateKey is the server key. Start copies it into wireguard-go and
	// zeroes this copy.
	PrivateKey keys.PrivateKey

	// DNSUpstream is the resolver for in-tunnel DNS (ip:port). If invalid,
	// the first system resolver found at start is used; if none is found,
	// in-tunnel DNS is disabled.
	DNSUpstream netip.AddrPort

	// Logf receives operational log lines (never key material). Nil
	// discards them. Verbose adds wireguard-go's own verbose log.
	Logf    func(format string, args ...any)
	Verbose bool

	// AuditEvents receives structured engine events without blocking. The
	// consumer owns this channel and must not close it; use a separate stop
	// signal for the consumer because forwarding callbacks can still unwind.
	// A nil channel disables emission; a full queue drops and counts events.
	AuditEvents chan<- AuditEvent

	// Strict rate limit for new flows per (device, service) of login-type
	// services (needed because local targets are dialled via
	// 127.0.0.1, which server-side login protection whitelists): more than RateMax new flows
	// within RateWindow refuses new flows of that pair for RateCooldown
	// and logs a warning. A service is login-type when its LoginProtect is
	// true, or unset with a target on this host whose target port is in
	// store.LoginPorts (see store.Service.LoginProtected). Every other
	// service, local or remote (e.g. a web UI that opens dozens of short
	// connections), is bounded only by MaxFlowsPerDevice and the DNS
	// limit. RateMax <= 0 disables it.
	RateWindow   time.Duration
	RateMax      int
	RateCooldown time.Duration

	// In-tunnel DNS per device: more than DNSRateMax queries (UDP
	// datagrams, or TCP connections) within DNSRateWindow drops further
	// queries of that device for DNSRateCooldown, with one warning.
	// DNSRateMax <= 0 disables it.
	DNSRateWindow   time.Duration
	DNSRateMax      int
	DNSRateCooldown time.Duration

	// MaxFlowsPerDevice caps the live flows (TCP connections and UDP
	// associations, DNS included) of one device; new ones beyond it are
	// refused, with one warning per RateCooldown. <= 0 disables it.
	MaxFlowsPerDevice int

	DialTimeout      time.Duration // outbound connect timeout
	HalfCloseTimeout time.Duration // idle limit for the remaining direction after one side closed
	UDPIdleTimeout   time.Duration // a UDP flow without packets either way is closed after this
	DNSIdleTimeout   time.Duration
	TCPKeepAlive     time.Duration // keepalive idle/interval on both legs

	// isLocal overrides local-target detection (tests).
	isLocal func(host string) bool
	// dialHook replaces the TCP dialer (tests).
	dialHook func(ctx context.Context, addr string) (net.Conn, error)
}

// DefaultConfig returns the built-in defaults for the given settings. The
// caller sets PrivateKey (and optionally ListenAddr, DNSUpstream, Logf).
func DefaultConfig(set store.Settings) Config {
	return Config{
		ListenPort:        set.ListenPort,
		MTU:               set.MTU,
		DeviceCIDR:        set.DeviceCIDR,
		ServiceCIDR:       set.ServiceCIDR,
		RelayMode:         set.RelayMode,
		RelayListen:       set.RelayListen,
		RelayURL:          set.RelayURL,
		RelaySPKISHA256:   set.RelaySPKISHA256,
		RateWindow:        time.Minute,
		RateMax:           30,
		RateCooldown:      5 * time.Minute,
		DNSRateWindow:     10 * time.Second,
		DNSRateMax:        200,
		DNSRateCooldown:   30 * time.Second,
		MaxFlowsPerDevice: 256,
		DialTimeout:       10 * time.Second,
		HalfCloseTimeout:  2 * time.Minute,
		UDPIdleTimeout:    2 * time.Minute,
		DNSIdleTimeout:    15 * time.Second,
		TCPKeepAlive:      30 * time.Second,
	}
}

// ServerIP returns the engine's own tunnel address (first host of the
// device CIDR), which also serves DNS.
func (c *Config) ServerIP() netip.Addr { return store.ServerIP(c.DeviceCIDR) }

func (c *Config) validate() error {
	if c.MTU < 1280 || c.MTU > 1500 {
		return fmt.Errorf("engine: MTU %d out of range 1280-1500", c.MTU)
	}
	for _, p := range []netip.Prefix{c.DeviceCIDR, c.ServiceCIDR} {
		if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() {
			return fmt.Errorf("engine: %s is not a masked IPv4 CIDR", p)
		}
	}
	if c.DeviceCIDR.Overlaps(c.ServiceCIDR) {
		return fmt.Errorf("engine: device CIDR %s overlaps service CIDR %s", c.DeviceCIDR, c.ServiceCIDR)
	}
	if c.ListenAddr.IsValid() && !c.ListenAddr.Is4() {
		return fmt.Errorf("engine: listen address %s is not IPv4", c.ListenAddr)
	}
	if c.PrivateKey.IsZero() {
		return fmt.Errorf("engine: no server private key")
	}
	if c.DialTimeout <= 0 || c.HalfCloseTimeout <= 0 || c.UDPIdleTimeout <= 0 || c.DNSIdleTimeout <= 0 {
		return fmt.Errorf("engine: timeouts must be positive")
	}
	return nil
}

func (c *Config) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

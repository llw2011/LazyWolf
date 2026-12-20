package client

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"lazywolf/internal/endpoint"
	"lazywolf/internal/relay"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/tunnel"
	"lazywolf/internal/wgnet"
)

// RelayDial is the device-side TLS relay configuration (from profile or
// --path-force=relay-tls). Secret is 32 bytes; the caller zeroes it.
type RelayDial struct {
	Addr   string // host:port
	Pin    tlspin.Pin
	Secret []byte
	NodeID relay.NodeID
	Dial   relay.DialFunc // optional; Android protect
}

// applyPathForce adjusts endpoints and bind for --path-force / relay TLS.
// It may replace cfg.Endpoints and wrap cfg.Bind as PathBind.
func applyPathForce(cfg *tunnel.Config, bind *wgnet.UDPBind, opt RunOptions) (*wgnet.PathBind, error) {
	if err := tunnel.ValidatePathForce(opt.PathForce); err != nil {
		return nil, err
	}
	if opt.PathForce != tunnel.PathForceRelayTLS {
		return nil, nil
	}
	if opt.Relay.Addr == "" || opt.Relay.Pin.IsZero() || len(opt.Relay.Secret) != relay.SecretSize {
		return nil, fmt.Errorf("client: path-force=relay-tls needs relay addr, pin and 32-byte secret")
	}
	nodeID := opt.Relay.NodeID
	if nodeID == (relay.NodeID{}) {
		var err error
		nodeID, err = relay.NewNodeID()
		if err != nil {
			return nil, err
		}
	}
	secret := append([]byte(nil), opt.Relay.Secret...)
	addr := opt.Relay.Addr
	pin := opt.Relay.Pin
	dial := opt.Relay.Dial
	raw := addr
	if !strings.HasPrefix(raw, "relay-tls://") {
		raw = "relay-tls://" + raw
	}
	cfg.Endpoints = []string{raw}
	cfg.PathForce = tunnel.PathForceRelayTLS
	cfg.RelayTLSHostPort = addr

	pb := &wgnet.PathBind{
		Inner: bind,
		TLSDial: func() (wgnet.DataStream, error) {
			return relay.NewLazyDeviceSession(addr, pin, nodeID, secret, dial), nil
		},
	}
	cfg.Bind = pb
	// Resolve relay-tls:// to an AddrPort for State display; IpcSet keeps the marker.
	baseResolve := cfg.Resolve
	cfg.Resolve = func(ctx context.Context, ep string) (netip.AddrPort, error) {
		if tunnel.IsRelayTLSEndpoint(ep) {
			hp := tunnel.RelayTLSRaw(ep)
			if ap, err := netip.ParseAddrPort(hp); err == nil && ap.Addr().Is4() {
				return ap, nil
			}
			if baseResolve != nil {
				return baseResolve(ctx, hp)
			}
			return netip.AddrPort{}, fmt.Errorf("client: cannot resolve relay-tls endpoint")
		}
		if baseResolve == nil {
			return netip.AddrPort{}, fmt.Errorf("client: no resolver")
		}
		return baseResolve(ctx, ep)
	}
	return pb, nil
}

// fillPathBindRaw sets PathBind.Raw after the UDP socket is open.
func fillPathBindRaw(pb *wgnet.PathBind, bind *wgnet.UDPBind) {
	if pb == nil || bind == nil {
		return
	}
	pb.Raw = bind.UDPConn()
}

// LoadRelayDial builds a RelayDial from the profile's relay_url / pin and
// dir\relay.dpapi. Missing pieces return a clear error (caller may fall
// back to CLI flags).
func LoadRelayDial(dir string, p *Profile) (RelayDial, error) {
	if p == nil || p.RelayURL == "" || p.RelaySPKISHA256 == "" {
		return RelayDial{}, fmt.Errorf("client: profile has no saved relay")
	}
	pin, err := tlspin.Parse(p.RelaySPKISHA256)
	if err != nil || pin.IsZero() {
		return RelayDial{}, fmt.Errorf("client: profile relay pin: %w", err)
	}
	secret, err := LoadRelaySecret(dir)
	if err != nil {
		return RelayDial{}, fmt.Errorf("client: load relay secret: %w", err)
	}
	if len(secret) != relay.SecretSize {
		clear(secret)
		return RelayDial{}, fmt.Errorf("client: relay secret length %d, want %d", len(secret), relay.SecretSize)
	}
	return RelayDial{Addr: p.RelayURL, Pin: pin, Secret: secret}, nil
}

// directEndpoints drops relay:// and relay-tls:// markers so ordinary
// endpoint rotation never treats the TLS listen port as a WireGuard peer.
// Resolve already refuses those markers; filtering keeps them out of the
// active list until M3 ladder promotion.
func directEndpoints(eps []string) []string {
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		if _, ok := endpoint.StripRelayScheme(ep); ok {
			continue
		}
		out = append(out, ep)
	}
	return out
}

// silence unused net import when DialFunc unused in some builds
var _ = net.ErrClosed
var _ = context.Background

// applyEnhancedPath keeps direct WireGuard UDP endpoints first and appends
// a relay-tls:// endpoint last when relay credentials are available. Direct
// UDP is the path to the server (and the base for device-to-device hole
// punch). When UDP is blocked the endpoint rotator can move to the TLS
// relay that only forwards already encrypted WireGuard packets.
func applyEnhancedPath(cfg *tunnel.Config, bind *wgnet.UDPBind, opt RunOptions) (*wgnet.PathBind, error) {
	eps := directEndpoints(cfg.Endpoints)
	if len(eps) == 0 {
		return nil, fmt.Errorf("client: enhanced mode needs a direct endpoint host:port")
	}
	if opt.Relay.Addr == "" || opt.Relay.Pin.IsZero() || len(opt.Relay.Secret) != relay.SecretSize {
		cfg.Endpoints = eps
		return nil, nil
	}
	nodeID := opt.Relay.NodeID
	if nodeID == (relay.NodeID{}) {
		var err error
		nodeID, err = relay.NewNodeID()
		if err != nil {
			return nil, err
		}
	}
	secret := append([]byte(nil), opt.Relay.Secret...)
	addr := opt.Relay.Addr
	pin := opt.Relay.Pin
	dial := opt.Relay.Dial
	raw := addr
	if !strings.HasPrefix(raw, "relay-tls://") {
		raw = "relay-tls://" + raw
	}
	cfg.Endpoints = append(eps, raw)
	cfg.RelayTLSHostPort = addr
	pb := &wgnet.PathBind{
		Inner: bind,
		TLSDial: func() (wgnet.DataStream, error) {
			return relay.NewLazyDeviceSession(addr, pin, nodeID, secret, dial), nil
		},
	}
	cfg.Bind = pb
	baseResolve := cfg.Resolve
	cfg.Resolve = func(ctx context.Context, ep string) (netip.AddrPort, error) {
		if tunnel.IsRelayTLSEndpoint(ep) {
			hp := tunnel.RelayTLSRaw(ep)
			if ap, err := netip.ParseAddrPort(hp); err == nil && ap.Addr().Is4() {
				return ap, nil
			}
			if baseResolve != nil {
				return baseResolve(ctx, hp)
			}
			return netip.AddrPort{}, fmt.Errorf("client: cannot resolve relay-tls endpoint")
		}
		if baseResolve == nil {
			return netip.AddrPort{}, fmt.Errorf("client: no resolver")
		}
		return baseResolve(ctx, ep)
	}
	return pb, nil
}

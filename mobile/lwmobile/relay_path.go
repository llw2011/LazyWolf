package lwmobile

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/conn"

	"lazywolf/internal/relay"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/tunnel"
	"lazywolf/internal/wgnet"
)

// applyRelayTLSForce rewrites cfg for path-force=relay-tls using the
// profile's saved relay_url / pin and the sealed HELLO secret. The
// returned PathBind wraps bind; caller should set Raw after Open when
// available. dial may be nil (system TCP) or a protected dialer.
func applyRelayTLSForce(cfg *tunnel.Config, bind conn.Bind, prof *profile, secret []byte, dial relay.DialFunc) (*wgnet.PathBind, error) {
	if prof == nil || prof.RelayURL == "" || prof.RelaySPKISHA256 == "" {
		return nil, errorf(CodeProfile, "profile: path-force=relay-tls needs saved relay_url and relay_spki_sha256")
	}
	if len(secret) != relay.SecretSize {
		return nil, errorf(CodePSK, "relay secret must be %d bytes", relay.SecretSize)
	}
	pin, err := tlspin.Parse(prof.RelaySPKISHA256)
	if err != nil || pin.IsZero() {
		return nil, errorf(CodeProfile, "profile: relay_spki_sha256 is not a TLS pin")
	}
	nodeID, err := relay.NewNodeID()
	if err != nil {
		return nil, errorf(CodeStart, "relay node id: %v", err)
	}
	addr := prof.RelayURL
	raw := addr
	if !strings.HasPrefix(raw, "relay-tls://") {
		raw = "relay-tls://" + raw
	}
	cfg.Endpoints = []string{raw}
	cfg.PathForce = tunnel.PathForceRelayTLS
	cfg.RelayTLSHostPort = addr
	baseResolve := cfg.Resolve
	// Keep the stream object, not the underlying TLS connection. Re-dial
	// through the same checked physical-network resolver as preflight while
	// retaining the host name for TLS and the profile's original pin.
	stream := relay.NewLazyDeviceSession(addr, pin, nodeID, secret, relayDial(baseResolve, dial))
	cfg.ResetMobileRelay = stream.ResetTransport
	pb := &wgnet.PathBind{
		Inner: bind,
		TLSDial: func() (wgnet.DataStream, error) {
			return stream, nil
		},
	}
	cfg.Bind = pb
	cfg.Resolve = func(ctx context.Context, ep string) (netip.AddrPort, error) {
		if tunnel.IsRelayTLSEndpoint(ep) {
			hp := tunnel.RelayTLSRaw(ep)
			if ap, err := netip.ParseAddrPort(hp); err == nil && ap.Addr().Is4() {
				return ap, nil
			}
			if baseResolve != nil {
				return baseResolve(ctx, hp)
			}
			return netip.AddrPort{}, fmt.Errorf("lwmobile: cannot resolve relay-tls endpoint")
		}
		if baseResolve == nil {
			return netip.AddrPort{}, fmt.Errorf("lwmobile: no resolver")
		}
		return baseResolve(ctx, ep)
	}
	return pb, nil
}

func relayDial(resolve func(context.Context, string) (netip.AddrPort, error), dial relay.DialFunc) relay.DialFunc {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, tlspin.DialTimeout)
		defer cancel()
		if resolve != nil {
			ap, err := resolve(ctx, address)
			if err != nil {
				return nil, err
			}
			address = ap.String()
		}
		return dial(ctx, network, address)
	}
}

func protectedDial(guard SocketGuard) relay.DialFunc {
	if guard == nil {
		return nil
	}
	d := net.Dialer{Control: protectControl(guard)}
	return d.DialContext
}

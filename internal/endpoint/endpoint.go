// Package endpoint checks and resolves a client's server endpoint
// (host:port). It is plain Go (net, netip) with no platform code, so the
// Windows client (internal/client) and the Android binding
// (mobile/lwmobile) apply the same rules; store.ValidateEndpoint (the
// console's settings) uses Valid for the syntax.
package endpoint

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/claimuri"
)

// ErrInvalid wraps a syntax failure (same text as store.ErrInvalid).
var ErrInvalid = errors.New("invalid")

// ErrIPv6 reports an IPv6 server endpoint: the client tunnel, its bind
// and its forwards are IPv4 only.
var ErrIPv6 = errors.New("客户端仅支持 IPv4")

// MaxLen bounds an endpoint string.
const MaxLen = 260

// Valid reports whether ep is "host:port" with a DNS name or IP address
// (IPv6 in brackets, no zone, not unspecified or multicast) and a
// canonical port 1-65535.
// StripRelayScheme returns host:port for relay:// or relay-tls:// endpoints,
// or ("", false) when ep is not a relay scheme.
func StripRelayScheme(ep string) (hostport string, ok bool) {
	for _, p := range []string{"relay-tls://", "relay://"} {
		if strings.HasPrefix(ep, p) {
			return strings.TrimPrefix(ep, p), true
		}
	}
	return "", false
}

func Valid(ep string) bool {
	if hp, ok := StripRelayScheme(ep); ok {
		ep = hp
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil || len(ep) > MaxLen {
		return false
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 || port != strconv.FormatUint(p, 10) {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast()
	}
	return validDNSName(host)
}

func validDNSName(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// ErrRelayNotDirect reports a relay:// or relay-tls:// marker that is
// valid as stored metadata but is not a WireGuard UDP peer address.
var ErrRelayNotDirect = errors.New("relay endpoint is not a direct WireGuard path")

// Check validates a server endpoint for the client: Valid, never an IPv6
// literal, and never a pasted claim link or code (refused with a fixed
// message that does not repeat it). relay:// and relay-tls:// markers are
// accepted after the scheme is stripped (claim may append them).
func Check(ep string) error {
	hostport := ep
	if hp, ok := StripRelayScheme(ep); ok {
		hostport = hp
	} else if claimuri.LooksLikeClaim(ep) {
		return errors.New(claimuri.NotA("a host:port endpoint"))
	}
	if !Valid(ep) {
		return fmt.Errorf("%w: endpoint %q must be host:port (a DNS name or IP address, IPv6 in brackets, port 1-65535)", ErrInvalid, ep)
	}
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return err
	}
	if a, err := netip.ParseAddr(host); err == nil && !a.Is4() {
		return fmt.Errorf("IPv6 endpoint refused: %w", ErrIPv6)
	}
	return nil
}

// ResolveTimeout bounds one resolution.
const ResolveTimeout = 5 * time.Second

// Resolve turns ep (host:port) into an IPv4 address and port. An IP
// literal is used as is; a name is looked up (IPv4 only) through dns, or
// the system resolver when dns is invalid.
func Resolve(ctx context.Context, ep string, dns netip.AddrPort) (netip.AddrPort, error) {
	return ResolveWithLookup(ctx, ep, func(ctx context.Context, host string) ([]netip.Addr, error) {
		r := net.DefaultResolver
		if dns.IsValid() {
			r = &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, network, dns.String())
				},
			}
		}
		return r.LookupNetIP(ctx, "ip4", host)
	})
}

// ResolveWithLookup keeps the normal endpoint checks and deadline when the
// platform needs to do DNS on a specific network.
func ResolveWithLookup(ctx context.Context, ep string, lookup func(context.Context, string) ([]netip.Addr, error)) (netip.AddrPort, error) {
	if _, ok := StripRelayScheme(ep); ok {
		return netip.AddrPort{}, fmt.Errorf("client: endpoint %s: %w", ep, ErrRelayNotDirect)
	}
	if err := Check(ep); err != nil {
		if claimuri.LooksLikeClaim(ep) {
			return netip.AddrPort{}, fmt.Errorf("client: endpoint: %w", err)
		}
		return netip.AddrPort{}, fmt.Errorf("client: endpoint %s: %w", ep, err)
	}
	host, portStr, _ := net.SplitHostPort(ep)
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port < 1 {
		return netip.AddrPort{}, fmt.Errorf("client: endpoint %s: bad port", ep)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a, uint16(port)), nil
	}
	ctx, cancel := context.WithTimeout(ctx, ResolveTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return netip.AddrPort{}, err
	}
	addrs, err := lookup(ctx, host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("client: resolve %s: %w", host, err)
	}
	for _, a := range addrs {
		if a = a.Unmap(); a.Is4() {
			return netip.AddrPortFrom(a, uint16(port)), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("client: %s has no IPv4 address (%w)", host, ErrIPv6)
}

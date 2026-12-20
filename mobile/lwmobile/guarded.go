package lwmobile

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"lazywolf/internal/endpoint"
)

// SocketGuard is implemented by the VPN owner in the private worker process.
// ProtectSocket borrows the fd for this call; it must never close or retain it.
// LookupPhysicalIPv4 uses the platform resolver on a non-VPN Network and
// returns an IPv4 literal, or the empty string when no lookup is available.
type SocketGuard interface {
	ProtectSocket(fd int) bool
	LookupPhysicalIPv4(host string) string
}

// StartWithSocketGuard consumes fd on all outcomes, just like Start. Only
// a connected Unix packet socket enables the filtered transport. An actual
// VpnService TUN retains the original bind, DNS and fd handling.
func StartWithSocketGuard(fd int, profileJSON string, privateKey, psk []byte, guard SocketGuard) error {
	packet, err := packetDescriptor(fd)
	if err != nil || packet && guard == nil {
		if fd >= 0 {
			closeFD(fd)
		}
		clear(privateKey)
		clear(psk)
		return newErr(CodeFD, "unsupported VPN descriptor or missing socket guard")
	}
	if !packet {
		return Start(fd, profileJSON, privateKey, psk)
	}
	return std.startTransport(fd, profileJSON, privateKey, psk, nil, "", guard)
}

var errProtect = errors.New("VPN socket protection refused")

// Called by net before bind/connect, on both UDP listeners and each custom
// DNS dial (UDP or its TCP fallback). An unprotected fd is never published.
func protectControl(guard SocketGuard) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		protected := false
		err := c.Control(func(fd uintptr) { protected = guard.ProtectSocket(int(fd)) })
		if err != nil {
			return err
		}
		if !protected {
			return errProtect
		}
		return nil
	}
}

func guardedResolver(guard SocketGuard) func(context.Context, string, netip.AddrPort) (netip.AddrPort, error) {
	return func(ctx context.Context, ep string, dns netip.AddrPort) (netip.AddrPort, error) {
		return endpoint.ResolveWithLookup(ctx, ep, func(ctx context.Context, host string) ([]netip.Addr, error) {
			if !dns.IsValid() {
				// Stop/revoke must not wait for Android's blocking resolver.
				// The worker bounds the callback itself (also on API 28).
				result := make(chan string, 1)
				go func() { result <- guard.LookupPhysicalIPv4(host) }()
				var value string
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case value = <-result:
				}
				addr, err := netip.ParseAddr(value)
				if err != nil || !addr.Is4() {
					return nil, errors.New("physical network DNS unavailable")
				}
				return []netip.Addr{addr}, nil
			}
			d := net.Dialer{Control: protectControl(guard)}
			resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d.DialContext(ctx, network, dns.String())
			}}
			return resolver.LookupNetIP(ctx, "ip4", host)
		})
	}
}

package client

import (
	"context"
	"net/netip"

	"lazywolf/internal/endpoint"
)

// The endpoint rules live in internal/endpoint (shared with the Android
// binding, mobile/lwmobile); these names are kept for the client's
// callers.

// ErrIPv6Endpoint reports an IPv6 server endpoint: the client tunnel,
// its bind and its forwards are IPv4 only.
var ErrIPv6Endpoint = endpoint.ErrIPv6

// CheckEndpoint validates a server endpoint for the client (endpoint.Check):
// host:port as store.ValidateEndpoint accepts it, but never an IPv6
// literal or a pasted claim link.
func CheckEndpoint(ep string) error { return endpoint.Check(ep) }

// ResolveEndpoint turns ep (host:port) into an IPv4 address and port
// (endpoint.Resolve).
func ResolveEndpoint(ctx context.Context, ep string, dns netip.AddrPort) (netip.AddrPort, error) {
	return endpoint.Resolve(ctx, ep, dns)
}

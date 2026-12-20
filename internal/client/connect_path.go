package client

import (
	"context"
	"net/netip"
	"strings"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/endpoint"
	"lazywolf/internal/store"
	"lazywolf/internal/tunnel"
)

// connectPlan is how this run should talk to the server and whether
// authorized app routing (enhanced) is on.
type connectPlan struct {
	Mode       string // store.ConnectPathDirect or Enhanced
	PathForce  string // tunnel path-force for this run
	DeviceCIDR netip.Prefix
	Catalog    devicecatalog.Reply
}

// fetchConnectPlan reads the console connect_path once (not a poll).
// Enhanced supports shared applications with device-to-device UDP hole
// punching when endpoints are known; the transport prefers direct
// WireGuard UDP and keeps TLS relay as the last endpoint so UDP-blocked
// or hard NAT networks still reach the hub.
func fetchConnectPlan(ctx context.Context, p *Profile, s *Secrets) (connectPlan, error) {
	return connectPlanFor(ctx, p, s, false)
}

func connectPlanFor(ctx context.Context, p *Profile, s *Secrets, windows bool) (connectPlan, error) {
	plan := connectPlan{Mode: store.ConnectPathDirect, PathForce: tunnel.PathForceDirect}
	if p != nil && strings.TrimSpace(p.Path) == tunnel.PathForceRelayTLS {
		plan.PathForce = tunnel.PathForceRelayTLS
	}
	if p == nil || s == nil || p.CatalogVersion == 0 {
		return plan, nil
	}
	r, prefix, err := fetchCatalog(ctx, p, s, windows)
	if err != nil {
		return plan, err
	}
	p.APIPrefix = prefix // keep push and punch reports on the same mount for this run
	plan.Catalog = r
	plan.Mode = store.NormConnectPath(r.ConnectPath)
	if cidr, err := netip.ParsePrefix(strings.TrimSpace(r.DeviceCIDR)); err == nil && cidr.IsValid() && cidr.Addr().Is4() {
		plan.DeviceCIDR = cidr.Masked()
	}
	if plan.Mode == store.ConnectPathEnhanced {
		plan.PathForce = enhancedHubPath(p)
	}
	return plan, nil
}

// A standalone relay can be the home's only reachable entry. Its TLS
// listener is not a WireGuard UDP endpoint. Keep normal UDP preference
// whenever the invitation also includes an actual direct candidate,
// regardless of where the relay marker appears in the list.
func enhancedHubPath(p *Profile) string {
	path := tunnel.PathForceDirect
	if strings.TrimSpace(p.Path) != tunnel.PathForceRelayTLS || p.RelayURL == "" {
		return path
	}
	for _, ep := range p.Endpoints {
		addr, marker := endpoint.StripRelayScheme(ep)
		if !marker {
			return tunnel.PathForceDirect
		}
		if strings.EqualFold(addr, p.RelayURL) {
			path = tunnel.PathForceRelayTLS
		}
	}
	return path
}

// WithDeviceRoutes adds the device CIDR to AllowedIPs when enhanced so
// traffic to other devices enters the tunnel. Direct mesh peers take a
// /32 when hole punch succeeds; otherwise the server hub forwards.
func WithDeviceRoutes(allowed []netip.Prefix, deviceCIDR netip.Prefix) []netip.Prefix {
	if !deviceCIDR.IsValid() {
		return allowed
	}
	want := deviceCIDR.Masked()
	for _, a := range allowed {
		if a == want {
			return allowed
		}
	}
	out := append([]netip.Prefix(nil), allowed...)
	return append(out, want)
}

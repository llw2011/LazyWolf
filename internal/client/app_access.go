package client

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

// A route is bound to a single app and peer identity. Endpoint churn does
// not revoke it. A new grant for the same port cannot inherit an old flow.
type appRoute struct {
	id, peer, key string
	endpoint      netip.AddrPort
	generation    uint64
}
type appLease struct {
	appRoute
	ctx    context.Context
	cancel context.CancelFunc
}
type appAccess struct {
	mu sync.Mutex
	// Inbound key is (authenticated source IP, local bridge port).
	inbound map[netip.AddrPort]appLease
	// Outbound key is the granted virtual service address.
	outbound map[netip.AddrPort]appLease
}

func reconcileApps(ctx context.Context, current map[netip.AddrPort]appLease, next map[netip.AddrPort]appRoute) map[netip.AddrPort]appLease {
	result := make(map[netip.AddrPort]appLease, len(next))
	for k, l := range current {
		if route, ok := next[k]; ok && route == l.appRoute {
			result[k] = l
		} else {
			l.cancel()
		}
	}
	for k, route := range next {
		if _, ok := result[k]; !ok {
			child, cancel := context.WithCancel(ctx)
			result[k] = appLease{route, child, cancel}
		}
	}
	return result
}

func (t *Tunnel) appRoutes(r devicecatalog.Reply) (map[netip.AddrPort]appRoute, map[netip.AddrPort]appRoute) {
	if !t.opt.Enhanced || r.ConnectPath != store.ConnectPathEnhanced || r.Validate() != nil {
		return nil, nil
	}
	prefix, err := netip.ParsePrefix(r.DeviceCIDR)
	if err != nil || !prefix.Contains(t.self) || !slices.Contains(t.profile.AllowedIPs, prefix) {
		return nil, nil
	}
	hub := store.ServerIP(prefix)
	if hub == t.self {
		return nil, nil
	}
	in, out := map[netip.AddrPort]appRoute{}, map[netip.AddrPort]appRoute{}
	for _, port := range r.Published {
		if !store.IsBridgePort(port) {
			return nil, nil
		}
		addr := netip.AddrPortFrom(hub, port)
		in[addr] = appRoute{key: t.profile.ServerPublicKey.String(), endpoint: addr}
	}
	peers := map[string]devicecatalog.Peer{}
	for _, p := range r.Peers {
		if p.ID == t.profile.DeviceID || p.TunnelIP == t.self.String() || p.PublicKey == t.profile.ServerPublicKey.String() {
			return nil, nil
		}
		peers[p.ID] = p
	}
	vips := map[string]netip.AddrPort{}
	for _, sv := range r.Services {
		ip, _ := netip.ParseAddr(sv.VirtualIP)
		vips[sv.ID] = netip.AddrPortFrom(ip, uint16(sv.Port))
	}
	for _, grant := range r.Routes {
		if !store.IsBridgePort(grant.Port) {
			return nil, nil
		}
		p := peers[grant.PeerID]
		ip, _ := netip.ParseAddr(p.TunnelIP)
		addr := netip.AddrPortFrom(ip, grant.Port)
		rule := appRoute{id: grant.ServiceID, peer: p.ID, key: p.PublicKey, endpoint: addr, generation: grant.Generation}
		if grant.Inbound {
			in[addr] = rule
		} else {
			out[vips[grant.ServiceID]] = rule
		}
	}
	return in, out
}

func (t *Tunnel) syncAccess(r devicecatalog.Reply) []devicecatalog.Peer {
	in, out := t.appRoutes(r)
	a := &t.access
	a.mu.Lock()
	defer a.mu.Unlock()
	a.inbound = reconcileApps(t.ctx, a.inbound, in)
	a.outbound = reconcileApps(t.ctx, a.outbound, out)
	// Older servers included every device. Install only the peers actually
	// referenced by an accepted app route, even on such mixed networks.
	if len(r.Routes) == 0 || in == nil || out == nil {
		return nil
	}
	needed := make(map[string]bool)
	for _, route := range r.Routes {
		needed[route.PeerID] = true
	}
	var peers []devicecatalog.Peer
	for _, peer := range r.Peers {
		if needed[peer.ID] {
			peers = append(peers, peer)
		}
	}
	return peers
}

// The source supplied by gVisor is checked against WireGuard AllowedIPs.
// No peer can acquire another device's grant by supplying a label or port.
func (a *appAccess) admit(src net.Addr, port uint16) (context.Context, bool) {
	remote, err := netip.ParseAddrPort(src.String())
	if err != nil {
		return nil, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	lease, ok := a.inbound[netip.AddrPortFrom(remote.Addr().Unmap(), port)]
	return lease.ctx, ok && lease.ctx.Err() == nil
}

func (a *appAccess) resolve(vip netip.AddrPort) (netip.AddrPort, context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if l, ok := a.outbound[vip]; ok {
		return l.endpoint, l.ctx
	}
	return vip, nil
}

package client

import (
	"net"
	"net/netip"
	"testing"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

func TestAppAccessRejectsInheritedLeasesOnCoalescedRegrant(t *testing.T) {
	const peer = "dev_0000000000000002"
	const shell = "svc_0000000000000001"
	prefix := netip.MustParsePrefix("10.66.66.0/24")
	c := Tunnel{
		ctx: t.Context(), opt: RunOptions{Enhanced: true}, self: netip.MustParseAddr("10.66.66.2"),
		profile: &Profile{DeviceID: "dev_0000000000000001", ServerPublicKey: newTestKeys(t).srv, AllowedIPs: []netip.Prefix{prefix}},
	}
	r := devicecatalog.Reply{
		Format: devicecatalog.Format, ConnectPath: store.ConnectPathEnhanced, DeviceCIDR: prefix.String(),
		Services:  []devicecatalog.Service{{ID: shell, Name: "ssh", VirtualIP: "10.66.67.2", Port: 2222, Proto: "tcp"}},
		Peers:     []devicecatalog.Peer{{ID: peer, Name: "other", TunnelIP: "10.66.66.3", PublicKey: newTestKeys(t).srv.String()}},
		Published: []uint16{3389},
		Routes: []devicecatalog.AppRoute{
			{ServiceID: shell, PeerID: peer, Port: 22, Generation: 5},
			{ServiceID: "svc_0000000000000002", PeerID: peer, Port: 3389, Inbound: true, Generation: 7},
		},
	}
	src := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("10.66.66.3:32000"))
	vip := netip.MustParseAddrPort("10.66.67.2:2222")
	legacy := r
	legacy.Routes, legacy.Published = nil, nil
	if peers := c.syncAccess(legacy); len(peers) != 0 {
		t.Fatal("legacy catalog installed unrestricted peer list")
	}
	r.Peers = append(r.Peers, devicecatalog.Peer{ID: "dev_0000000000000003", Name: "unrelated", TunnelIP: "10.66.66.4", PublicKey: newTestKeys(t).srv.String()})
	if peers := c.syncAccess(r); len(peers) != 1 || peers[0].ID != peer {
		t.Fatal("wrong peer set installed")
	}
	in, ok := c.access.admit(src, 3389)
	target, out := c.access.resolve(vip)
	if !ok || out == nil || target != netip.MustParseAddrPort("10.66.66.3:22") {
		t.Fatal("expected inbound and outbound direct grants")
	}
	r.Revision++
	r.Peers[0].Name = "renamed"
	r.Services[0].Name = "terminal"
	c.syncAccess(r)
	if in.Err() != nil || out.Err() != nil {
		t.Fatal("display-only update canceled a live flow")
	}
	// The removal snapshot never reached this subscriber. The endpoints and
	// app IDs are unchanged when their grants return.
	r.Routes[0].Generation++
	c.syncAccess(r)
	_, nextOut := c.access.resolve(vip)
	if out.Err() == nil || in.Err() != nil || nextOut == nil || nextOut.Err() != nil {
		t.Fatal("outbound regrant failed to replace only its old lease")
	}
	r.Routes[1].Generation++
	c.syncAccess(r)
	nextIn, ok := c.access.admit(src, 3389)
	if in.Err() == nil || !ok || nextOut.Err() != nil {
		t.Fatal("inbound regrant failed to replace only its old lease")
	}
	r.Routes[1].Generation = 0
	c.syncAccess(r)
	if r.Validate() == nil || nextIn.Err() == nil || nextOut.Err() == nil {
		t.Fatal("missing route generation must fail closed")
	}
}

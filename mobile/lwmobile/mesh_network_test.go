package lwmobile

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tunnel"
)

func TestAndroidPunchUsesOnlyPhysicalNetworkSnapshot(t *testing.T) {
	r := newRig(t)
	defer r.e.stop()
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	if err := r.e.start(7, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	m := &r.e.s.mesh
	if err := r.e.networkChanged("192.0.2.4,10.66.66.3,10.1.0.1,::ffff:192.0.2.4,127.0.0.1,169.254.0.1,224.1.2.3,0.0.0.0,255.255.255.255,2001:db8::1"); err != nil {
		t.Fatal(err)
	}
	r.settle()
	want := []string{"10.1.0.1:51820", "192.0.2.4:51820"}
	if got := m.punchEndpoints(51820); !slices.Equal(got, want) || len(m.punchEndpoints(0)) != 0 {
		t.Fatalf("invalid physical candidates: %v", got)
	}
	if err := r.e.networkChanged("10.0.1.9,10.0.1.8,10.0.1.7,10.0.1.6,10.0.1.5,10.0.1.4,10.0.1.3,10.0.1.2,10.0.1.1"); err != nil {
		t.Fatal(err)
	}
	if got := m.punchEndpoints(4321); len(got) != devicecatalog.MaxPunchEndpoints || got[0] != "10.0.1.1:4321" {
		t.Fatalf("wrong address set or port after handover: %v", got)
	}
	if err := r.e.networkChanged(""); err != nil || len(m.punchEndpoints(4321)) != 0 {
		t.Fatal("lost network still advertised a physical address")
	}
}

func TestAndroidMeshHandoverDiscardsTranslationAndRechecksLAN(t *testing.T) {
	peer := testMeshPeer(t)
	peer.Endpoints = []string{"10.1.2.3:41000"}
	local := []netip.Addr{netip.MustParseAddr("192.168.8.10")}
	physical := tunnel.NewPushNet(local)
	c := &retainedHandshakeCore{}
	m := &meshController{physical: physical, pending: []devicecatalog.Peer{peer}}
	m.attach(c)
	defer m.close()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[peer.ID]
	c.endpoint, c.handshake = netip.MustParseAddrPort("192.168.8.2:41000"), st.addedAt
	m.reconcileLocked()
	peer.Endpoints = []string{"10.1.2.3:42000"}
	m.applyMeshPeersLocked([]devicecatalog.Peer{peer})
	if c.endpoint != netip.MustParseAddrPort("192.168.8.2:42000") || len(st.candidates) != 2 {
		t.Fatal("same network lost its authenticated port translation")
	}
	c.handshake = st.addedAt
	m.reconcileLocked()
	if !c.direct {
		t.Fatal("fresh handshake did not confirm the new port")
	}
	// A replacement network can have the same IPv4. A catalog update
	// can beat the queued status notification to the mesh lock.
	physical.Set(local)
	peer.Endpoints = []string{"10.1.2.3:43000"}
	m.applyMeshPeersLocked([]devicecatalog.Peer{peer})
	if c.direct || c.endpoint != netip.MustParseAddrPort("10.1.2.3:43000") || len(st.candidates) != 1 {
		t.Fatal("old network translation crossed an equal-address handover")
	}
	c.handshake = st.addedAt.Add(-time.Millisecond)
	m.reconcileLocked()
	if c.direct {
		t.Fatal("old handshake reinstated a route after handover")
	}
	physical.Set(nil)
	m.reconcileLocked()
	if st.demote != nil || st.endpoint.IsValid() || c.removals != 1 {
		t.Fatal("network loss retained an active candidate")
	}
	peer.Endpoints = []string{"10.1.2.3:44000", "10.1.2.4:44000"}
	m.applyMeshPeersLocked([]devicecatalog.Peer{peer})
	if st.endpoint.IsValid() {
		t.Fatal("catalog probed while offline")
	}
	physical.Set([]netip.Addr{netip.MustParseAddr("10.1.2.10")})
	m.reconcileLocked()
	if c.direct || st.endpoint != netip.MustParseAddrPort(peer.Endpoints[0]) ||
		meshCandidateGrace(st, m.local) != meshLANCandidateGrace || nextCandidateIdx(st, m.local) != 1 {
		t.Fatal("new network failed to use the latest catalog and its own LAN")
	}
	c.handshake = st.addedAt
	m.reconcileLocked()
	if !c.direct {
		t.Fatal("direct did not recover on the new network")
	}
}

func TestAndroidPunchHandoverCancelsInFlightAndCoalesces(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &catalogSession{report: make(chan context.Context, 1)}
	c.requestReport(ctx)
	first := <-c.report
	c.requestReport(ctx)
	c.requestReport(ctx)
	if first.Err() == nil || len(c.report) != 1 {
		t.Fatal("handover retained a previous report")
	}
	last := <-c.report
	if last.Err() != nil {
		t.Fatal("latest report was canceled early")
	}
	cancel()
	if last.Err() == nil {
		t.Fatal("report outlived the tunnel session")
	}
}

func TestMobileOffSubnetCandidateUsesShortGrace(t *testing.T) {
	local := netip.MustParseAddr("10.9.2.3")
	st := &meshPeerState{candidates: []netip.AddrPort{netip.MustParseAddrPort("10.23.4.5:43000"), netip.MustParseAddrPort("203.0.113.9:53405")}}
	if meshCandidateGrace(st, []netip.Addr{local}) != meshLANCandidateGrace {
		t.Fatal("off-subnet LAN guess stalled hub-observed mapping")
	}
}

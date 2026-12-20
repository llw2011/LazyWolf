package lwmobile

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tunnel"
)

func testMeshPeer(t *testing.T) devicecatalog.Peer {
	t.Helper()
	priv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zero()
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return devicecatalog.Peer{
		ID: "dev_0123456789abcdef", Name: "peer", TunnelIP: "10.66.66.9",
		PublicKey: pub.String(), Endpoints: []string{"192.0.2.9:12345"},
	}
}

func setMeshPeers(t *testing.T, e *engine, peers ...devicecatalog.Peer) {
	t.Helper()
	raw, err := json.Marshal(peers)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.configureMeshPeers(string(raw)); err != nil {
		t.Fatal(err)
	}
}

func TestMeshLabQueuesPeersUntilCoreReady(t *testing.T) {
	r := newRig(t)
	r.e.d.meshLab = true
	defer r.e.stop()
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	peer := testMeshPeer(t)
	setMeshPeers(t, r.e, peer)
	if err := r.e.start(7, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	if err := r.e.networkChanged("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	r.settle()
	assertMeshUpserts(t, r.cores[0], 1)
}

func assertMeshUpserts(t *testing.T, c *fakeCore, want int) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.upserts != want {
		t.Fatalf("mesh peer applied %d times, want %d", c.upserts, want)
	}
}

func TestMeshRestartReinstallsPeerWithoutReusingPreviousSnapshot(t *testing.T) {
	r := newRig(t)
	r.e.d.meshLab = true
	defer r.e.stop()
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	peer := testMeshPeer(t)
	start := func(fd int) {
		t.Helper()
		if err := r.e.start(fd, profileJSON(t, nil), newKey(t), nil); err != nil {
			t.Fatal(err)
		}
	}
	start(7)
	// Normal Android order: Start, then a peer snapshot while waiting for a network.
	setMeshPeers(t, r.e, peer)
	if err := r.e.networkChanged("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	r.settle()
	first := &r.e.s.mesh
	first.onMeshEvent()
	assertMeshUpserts(t, r.cores[0], 1)
	r.e.stop()
	first.mu.Lock()
	if first.core != nil || first.settle != nil || len(first.states) != 0 || first.pending != nil {
		t.Error("stopped session retained mesh state")
	}
	first.mu.Unlock()

	// An empty catalog on Android can mean no ConfigureMeshPeers call at all.
	start(8)
	r.settle()
	first.onMeshEvent() // a late notification for the old core
	assertMeshUpserts(t, r.cores[1], 0)
	setMeshPeers(t, r.e, peer)
	setMeshPeers(t, r.e, peer)
	assertMeshUpserts(t, r.cores[1], 1)
	r.e.stop()

	start(9)
	setMeshPeers(t, r.e, peer)
	r.settle()
	assertMeshUpserts(t, r.cores[2], 1)
}

// The real core retains its last endpoint and handshake after clearing /32.
type retainedHandshakeCore struct {
	fakeCore
	endpoint  netip.AddrPort
	handshake time.Time
	direct    bool
	removals  int
}

func (c *retainedHandshakeCore) RemoveMeshPeer(keys.PublicKey) error {
	c.removals++
	c.direct = false
	c.endpoint = netip.AddrPort{}
	c.handshake = time.Time{}
	return nil
}

func (c *retainedHandshakeCore) UpsertMeshPeer(peer tunnel.MeshPeer) error {
	c.endpoint = peer.Endpoint
	c.direct = peer.AllowedIP.IsValid()
	return nil
}

func (c *retainedHandshakeCore) ClearMeshPeerRoute(keys.PublicKey) error {
	c.direct = false
	return nil
}

func (c *retainedHandshakeCore) MeshPeerLive(keys.PublicKey) (time.Time, netip.AddrPort, bool) {
	return c.handshake, c.endpoint, true
}

func TestWithdrawnMeshCandidateCannotReviveFromOldHandshake(t *testing.T) {
	peer := testMeshPeer(t)
	c := &retainedHandshakeCore{}
	m := &meshController{pending: []devicecatalog.Peer{peer}}
	m.attach(c)
	defer m.close()
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.states[peer.ID]
	c.handshake = state.addedAt
	m.reconcileLocked()
	if !c.direct || state.demote == nil {
		t.Fatal("valid candidate and handshake did not promote the route")
	}
	peer.Endpoints = nil
	oldEndpoint := c.endpoint
	m.applyMeshPeersLocked([]devicecatalog.Peer{peer})
	m.applyMeshPeersLocked([]devicecatalog.Peer{peer})
	if c.direct || state.demote != nil || c.removals != 1 {
		t.Fatal("withdrawing the last candidate must remove the peer and its timer exactly once")
	}
	m.reconcileLocked() // a queued status or settle event
	if c.direct || state.endpoint.IsValid() || state.demote != nil {
		t.Fatal("old handshake restored the withdrawn route")
	}
	peer.Endpoints = []string{"192.0.2.9:56789"}
	m.applyMeshPeersLocked([]devicecatalog.Peer{peer})
	c.endpoint = oldEndpoint
	c.handshake = state.addedAt.Add(-time.Millisecond)
	m.reconcileLocked()
	if c.direct || state.endpoint != netip.MustParseAddrPort(peer.Endpoints[0]) {
		t.Fatal("an unconfirmed old endpoint replaced the new candidate")
	}
}

func TestMeshRetainsTranslatedEndpointOnlyWhileAdvertisedCandidateRemains(t *testing.T) {
	peer := testMeshPeer(t)
	c := &retainedHandshakeCore{}
	m := &meshController{pending: []devicecatalog.Peer{peer}}
	m.attach(c)
	defer m.close()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[peer.ID]
	translated := netip.MustParseAddrPort("198.51.100.22:31337")
	c.handshake, c.endpoint = st.addedAt, translated
	m.reconcileLocked()
	timer := st.demote
	peer.Endpoints = []string{"192.0.2.19:12345", peer.Endpoints[0]}
	m.applyMeshPeersLocked([]devicecatalog.Peer{peer})
	if !c.direct || st.endpoint != translated || st.candIdx != 1 || st.demote != timer {
		t.Fatal("catalog update disturbed a confirmed NAT path")
	}
	peer.Endpoints = peer.Endpoints[:1]
	m.applyMeshPeersLocked([]devicecatalog.Peer{peer})
	if c.direct || st.endpoint != netip.MustParseAddrPort(peer.Endpoints[0]) {
		t.Fatal("kept the translated path after removing the original candidate")
	}
}

func TestMeshDeadlineGovernsFallbackAndHandshakeRestoresDirect(t *testing.T) {
	peer := testMeshPeer(t)
	peer.Endpoints = append(peer.Endpoints, "192.0.2.9:54321")
	c := &retainedHandshakeCore{}
	m := &meshController{pending: []devicecatalog.Peer{peer}}
	m.attach(c)
	defer m.close()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[peer.ID]
	expire := func() {
		t.Helper()
		deadline := st.demote
		if deadline == nil {
			t.Fatal("expected a pending mesh deadline")
		}
		deadline.Stop()
		m.reconcileMeshPeerLocked(st, deadline)
	}
	first := st.demote
	expire()
	second := st.demote
	m.reconcileMeshPeerLocked(st, first)
	if st.candIdx != 1 || st.demote != second || c.direct {
		t.Fatal("an expired timer advanced the new candidate")
	}
	c.handshake = st.addedAt
	m.reconcileLocked()
	if !c.direct {
		t.Fatal("confirmed candidate was not promoted")
	}
	st.addedAt = time.Now().Add(-meshHandshakeFresh - time.Minute)
	c.handshake = st.addedAt
	freshness := st.demote
	m.reconcileLocked()
	if st.stalePending || st.demote != freshness {
		t.Fatal("ordinary status started demotion before the deadline")
	}
	expire()
	grace := st.demote
	m.reconcileLocked()
	m.reconcileMeshPeerLocked(st, freshness)
	if !c.direct || !st.stalePending || st.demote != grace {
		t.Fatal("late timer or status interrupted the rekey grace")
	}
	expire()
	if c.direct || st.demote != nil {
		t.Fatal("stale direct route did not yield to the hub")
	}
	c.handshake = time.Now()
	m.reconcileLocked()
	if !c.direct || st.demote == nil {
		t.Fatal("a fresh handshake did not restore direct routing")
	}
}

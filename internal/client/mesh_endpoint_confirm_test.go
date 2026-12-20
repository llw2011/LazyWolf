package client

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tunnel"
)

func TestMeshHandshakeConfirmsEndpointRejectsPriorSession(t *testing.T) {
	added := time.Now()
	prior := added.Add(-30 * time.Second)
	if meshHandshakeConfirmsEndpoint(prior, added) {
		t.Fatal("handshake from before candidate switch must not confirm")
	}
	live := added.Add(50 * time.Millisecond)
	if !meshHandshakeConfirmsEndpoint(live, added) {
		t.Fatal("handshake after candidate switch must confirm")
	}
	if meshHandshakeConfirmsEndpoint(added.Add(-time.Millisecond), added) {
		t.Fatal("a recent handshake before an endpoint change must not confirm")
	}
	if !meshHandshakeConfirmsEndpoint(added, added) {
		t.Fatal("a handshake at the candidate timestamp should confirm")
	}
	if meshHandshakeConfirmsEndpoint(time.Time{}, added) || meshHandshakeConfirmsEndpoint(live, time.Time{}) {
		t.Fatal("zero times must not confirm")
	}
}

// Like WireGuard, retain the previous handshake when an endpoint changes or
// its /32 is withdrawn. Drive the timers explicitly instead of sleeping.
type meshRouteRecorder struct {
	peer      tunnel.MeshPeer
	handshake time.Time
	writes    int
	nudges    int
}

func (r *meshRouteRecorder) UpsertMeshPeer(peer tunnel.MeshPeer) error {
	r.writes++
	r.peer = peer
	return nil
}

func (r *meshRouteRecorder) ClearMeshPeerRoute(keys.PublicKey) error {
	r.writes++
	r.peer.AllowedIP = netip.Prefix{}
	return nil
}

func (r *meshRouteRecorder) RemoveMeshPeer(keys.PublicKey) error {
	r.peer = tunnel.MeshPeer{}
	r.handshake = time.Time{}
	return nil
}

func (r *meshRouteRecorder) MeshPeerLive(keys.PublicKey) (time.Time, netip.AddrPort, bool) {
	return r.handshake, r.peer.Endpoint, r.peer.Endpoint.IsValid()
}

func (r *meshRouteRecorder) NudgeMeshPeer(keys.PublicKey) { r.nudges++ }
func (r *meshRouteRecorder) MeshFailure(keys.PublicKey, netip.Addr, time.Time) time.Time {
	return time.Time{}
}

func TestMeshWithdrawalAndCandidateChangeRequireNewHandshake(t *testing.T) {
	client := &Tunnel{}
	client.meshInit()
	core := &meshRouteRecorder{}
	peer := devicecatalog.Peer{ID: "dev_0000000000000001", PublicKey: (keys.PublicKey{1}).String(), TunnelIP: "10.66.66.2"}
	apply := func(endpoints ...string) {
		peer.Endpoints = endpoints
		client.applyMeshPeersLocked(core, []devicecatalog.Peer{peer})
	}
	client.mesh.mu.Lock()
	defer client.mesh.mu.Unlock()
	const first, second = "192.0.2.11:1234", "192.0.2.11:5678"
	apply(first)
	st := client.mesh.states[peer.ID]
	defer st.stopTimer()
	confirm := func() {
		t.Helper()
		core.handshake = st.addedAt
		client.reconcileMeshPeerLocked(core, st, nil)
		if !st.direct || core.peer.AllowedIP != netip.MustParsePrefix("10.66.66.2/32") {
			t.Fatal("new handshake failed to enable the device route")
		}
	}
	confirm()
	oldTimer := st.demote
	apply()
	client.reconcileMeshPeerLocked(core, st, nil)
	client.reconcileMeshPeerLocked(core, st, oldTimer)
	if st.direct || core.peer.AllowedIP.IsValid() || st.demote != nil || st.endpoint.IsValid() {
		t.Fatal("withdrawn endpoint restored from stale WireGuard state")
	}
	for _, candidate := range []string{first, second} {
		apply(candidate)
		if core.peer.Endpoint != ap(candidate) {
			t.Fatal("new candidate was not applied")
		}
		core.handshake = st.addedAt.Add(-time.Millisecond)
		core.peer.Endpoint = ap(first) // previous endpoint in a late status snapshot
		client.reconcileMeshPeerLocked(core, st, nil)
		if st.direct || core.peer.AllowedIP.IsValid() || st.endpoint != ap(candidate) {
			t.Fatal("old handshake enabled a new candidate")
		}
		core.peer.Endpoint = ap(candidate)
		confirm()
	}
	writes, nudges := core.writes, core.nudges
	apply(first, second)
	apply(first, second)
	if core.writes != writes || core.nudges != nudges || st.endpoint != ap(second) || st.candIdx != 1 {
		t.Fatal("catalog reorder disturbed a confirmed route")
	}
	// A roaming peer behind another gateway can authenticate from a
	// translated address and port that are absent from the catalog.
	translated := ap("198.51.100.22:31337")
	core.peer.Endpoint = translated
	client.reconcileMeshPeerLocked(core, st, nil)
	apply(second, first)
	if !st.direct || st.endpoint != translated || st.candIdx != 0 || core.writes != writes {
		t.Fatal("catalog reorder discarded an authenticated NAT mapping")
	}
	apply(first)
	if st.direct || core.peer.AllowedIP.IsValid() || st.endpoint != ap(first) {
		t.Fatal("withdrawing the advertised candidate did not retire its NAT mapping")
	}
}

func TestMeshAuthenticatedGatewayFollowsPortUntilWithdrawal(t *testing.T) {
	synctest.Test(t, checkGatewayPortChange)
}

func checkGatewayPortChange(t *testing.T) {
	client := &Tunnel{}
	client.meshInit()
	core := &meshRouteRecorder{}
	peer := devicecatalog.Peer{ID: "dev_0000000000000001", PublicKey: (keys.PublicKey{1}).String(), TunnelIP: "10.66.66.2"}
	client.mesh.mu.Lock()
	defer client.mesh.mu.Unlock()
	apply := func(endpoints ...string) {
		peer.Endpoints = endpoints
		client.applyMeshPeersLocked(core, []devicecatalog.Peer{peer})
	}
	apply("10.23.4.5:41000")
	st := client.mesh.states[peer.ID]
	defer st.stopTimer()
	core.peer.Endpoint = ap("192.168.9.2:41000")
	core.handshake = st.addedAt
	client.reconcileMeshPeerLocked(core, st, nil)
	if !st.direct || st.endpoint != core.peer.Endpoint {
		t.Fatal("did not learn the authenticated, translated address")
	}

	// No incoming packet on the new port yet. The first outbound probe
	// must target the known gateway, even when only the inside IP is listed.
	apply("10.23.4.5:42000")
	pending := st.punch
	apply("10.23.4.5:42000")
	client.reconcileMeshPeerLocked(core, st, nil)
	if pending == nil || st.punch != pending || st.direct || core.peer.AllowedIP.IsValid() {
		t.Fatal("repeated snapshot or stale handshake disrupted the gateway lead time")
	}
	elapse := func() {
		client.mesh.mu.Unlock()
		time.Sleep(meshGatewayLead)
		synctest.Wait()
		client.mesh.mu.Lock()
	}
	elapse()
	if core.peer.Endpoint != ap("192.168.9.2:42000") || st.direct || core.peer.AllowedIP.IsValid() {
		t.Fatal("new port must be probed via the gateway with traffic on the hub")
	}
	core.handshake = st.addedAt.Add(-time.Millisecond)
	client.reconcileMeshPeerLocked(core, st, nil)
	if st.direct || core.peer.AllowedIP.IsValid() {
		t.Fatal("old handshake promoted an unconfirmed port")
	}
	core.handshake = st.addedAt
	client.reconcileMeshPeerLocked(core, st, nil)
	writes := core.writes
	apply("10.23.4.5:42000")
	if !st.direct || !core.peer.AllowedIP.IsValid() || core.writes != writes {
		t.Fatal("repeated catalog changed an authenticated route")
	}
	apply("10.23.4.5:42400")
	core.peer.Endpoint = ap("192.168.9.2:42400")
	core.handshake = time.Now()
	elapse()
	if !st.direct || !core.peer.ConfirmOnly || st.endpoint != ap("192.168.9.2:42400") {
		t.Fatal("lost the new peer handshake during the gateway lead time")
	}
	apply("10.23.4.5:42500")
	apply()
	apply("10.23.4.5:43000")
	elapse()
	if core.peer.Endpoint != ap("10.23.4.5:43000") || st.direct {
		t.Fatal("withdrawal did not retire the learned gateway")
	}
}

func TestMeshOnlyActiveDeadlineMayDemoteAndFreshHandshakeRestoresDirect(t *testing.T) {
	client := &Tunnel{}
	client.meshInit()
	core := &meshRouteRecorder{}
	client.mesh.mu.Lock()
	defer client.mesh.mu.Unlock()
	st := &meshPeerState{pub: keys.PublicKey{1}, ip: netip.MustParseAddr("10.66.66.2"),
		candidates: []netip.AddrPort{ap("192.0.2.11:1234"), ap("192.0.2.11:5678")}}
	defer st.stopTimer()
	client.tryMeshCandidateLocked(core, st, 0)
	expire := func() {
		t.Helper()
		timer := st.demote
		if timer == nil {
			t.Fatal("missing deadline")
		}
		timer.Stop()
		client.reconcileMeshPeerLocked(core, st, timer)
	}
	old := st.demote
	expire()
	current := st.demote
	client.reconcileMeshPeerLocked(core, st, old)
	if st.candIdx != 1 || st.demote != current || core.peer.AllowedIP.IsValid() {
		t.Fatal("late deadline abandoned the next candidate")
	}
	core.handshake = st.addedAt
	client.reconcileMeshPeerLocked(core, st, nil)
	core.handshake = time.Now().Add(-meshHandshakeFresh - time.Second)
	expire()
	grace := st.demote
	client.reconcileMeshPeerLocked(core, st, nil)
	client.reconcileMeshPeerLocked(core, st, current)
	if !st.direct || !st.stalePending || st.demote != grace {
		t.Fatal("status or old timer cut the rekey grace short")
	}
	expire()
	if st.direct || core.peer.AllowedIP.IsValid() || st.demote != nil {
		t.Fatal("lost direct route did not fall back to hub")
	}
	core.handshake = time.Now()
	client.reconcileMeshPeerLocked(core, st, nil)
	if !st.direct || !core.peer.AllowedIP.IsValid() || st.demote == nil {
		t.Fatal("fresh handshake did not restore direct routing")
	}
}

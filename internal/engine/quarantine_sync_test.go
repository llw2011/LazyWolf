package engine

import (
	"net/netip"
	"sync/atomic"
	"testing"

	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

// This drives the real Sync with an in-memory Source and flow table, but no
// device, stack, listener or socket. The Source supplies the same empty
// device/grant/PSK view as a quarantined Store while retaining services.
// Existing WireGuard peer IPC and the actual Store failure are separate tests.
func TestSyncEmptyAuthorizationPublishesBeforeClosingFlows(t *testing.T) {
	src := testSnapshotSource(t)
	initial := src.EngineView()
	defer initial.Wipe()
	snapshot := buildSnapshot(&initial, srv, allLocal)
	cfg := DefaultConfig(initial.Settings)
	e := &Engine{
		cfg:      cfg,
		serverIP: srv,
		src:      src,
		isLocal:  allLocal,
		flows:    newFlowTable(),
		peers:    map[keys.PublicKey]peerState{},
		nicAddrs: map[netip.Addr]bool{},
	}
	// These services already exist on the simulated NIC; unchanged addresses
	// ensure Sync never needs the deliberately absent stack.
	for vip := range snapshot.vips {
		e.nicAddrs[vip] = true
	}
	e.snap.Store(snapshot)
	from := netip.MustParseAddr("10.66.66.2")
	var closed [3]atomic.Int32
	mkClose := func(index int) func() {
		return func() {
			current := e.snap.Load()
			if current == nil || len(current.devices) != 0 || len(current.grants) != 0 {
				t.Error("flow closed before empty authorization snapshot was published")
			} else if got := current.authorize(from, vip1, 3389, store.TCP); got.reason != denyUnknownSource {
				t.Errorf("new snapshot still allowed traffic: %q", got.reason)
			}
			if current != nil && (len(current.services) != len(snapshot.services) || !current.vips[vip1] || !current.vips[vip2]) {
				t.Error("quarantine dropped service metadata or VIPs")
			}
			closed[index].Add(1)
		}
	}
	flows := []*flow{
		{dev: "a", devName: "alice", svc: "rdp", proto: store.TCP, src: from, dst: vip1, port: 3389, closeFn: mkClose(0)},
		{dev: "a", devName: "alice", svc: "dnsish", proto: store.UDP, src: from, dst: vip2, port: 53, closeFn: mkClose(1)},
		{dev: "a", devName: "alice", proto: store.UDP, src: from, dst: srv, port: 53, closeFn: mkClose(2)},
	}
	for _, fl := range flows {
		if fl.svc != "" {
			decision := snapshot.authorize(fl.src, fl.dst, fl.port, fl.proto)
			if !decision.ok() {
				t.Fatalf("fixture flow unexpectedly denied: %s", decision.reason)
			}
			fl.dial = decision.svc.dial
		}
		if !fl.stillAllowed(snapshot) || e.flows.add(fl, 0) != added {
			t.Fatal("could not register an initially authorized flow")
		}
	}
	// Model only the store's published fail-closed EngineView; the Store's
	// actual uncertain-write handling is covered in its own package tests.
	src.update(func(v *store.EngineView) {
		v.Devices = nil
		v.Grants = nil
		clear(v.PSKs)
	})
	if err := e.Sync(); err != nil {
		t.Fatal(err)
	}
	if e.flows.count("") != 0 {
		t.Fatal("flows remain registered after authorization was removed")
	}
	for i, fl := range flows {
		if closed[i].Load() != 1 || !fl.killed.Load() || AuditReason(fl.closeReason.Load()) != AuditReasonPolicyChanged {
			t.Fatalf("flow %d was not closed exactly once for a policy change", i)
		}
		e.flows.remove(fl)
	}
	e.flows.wait()
	if err := e.Sync(); err != nil {
		t.Fatal(err)
	}
	for i := range closed {
		if closed[i].Load() != 1 {
			t.Fatalf("flow %d closed again on a repeated Sync", i)
		}
	}
}

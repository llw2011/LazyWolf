package engine

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// TestScheduleAlwaysRechecks: the re-check runs even when the first check
// logged something, so a second device whose handshake completes after
// the first check (its trigger coalesced into the pending one) is logged.
func TestScheduleAlwaysRechecks(t *testing.T) {
	w := &peerWatch{checkDelay: 20 * time.Millisecond, recheckDelay: 60 * time.Millisecond}
	var calls atomic.Int32
	done := make(chan struct{}, 4)
	check := func() int {
		calls.Add(1)
		done <- struct{}{}
		return 1 // the first check found a device
	}
	ctx := context.Background()
	w.schedule(ctx, check)
	w.schedule(ctx, check) // second device's trigger while pending: coalesced
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d checks ran", calls.Load())
		}
	}
	time.Sleep(150 * time.Millisecond)
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d checks, want first + re-check", n)
	}

	// Once ctx is done (engine closed) nothing runs.
	cctx, cancel := context.WithCancel(context.Background())
	w2 := &peerWatch{checkDelay: 20 * time.Millisecond, recheckDelay: 20 * time.Millisecond}
	var n2 atomic.Int32
	w2.schedule(cctx, func() int { n2.Add(1); return 0 })
	cancel()
	time.Sleep(100 * time.Millisecond)
	if n2.Load() != 0 {
		t.Fatalf("check ran after close")
	}
}

// TestSecondDeviceLoggedByRecheck: a device whose handshake is only
// visible after the first check is logged by the re-check.
func TestSecondDeviceLoggedByRecheck(t *testing.T) {
	logs := &logSink{t: t}
	e := &Engine{cfg: Config{Logf: logs.logf}}
	e.watch.checkDelay, e.watch.recheckDelay = 20*time.Millisecond, 60*time.Millisecond
	hs := time.Now()
	a := PeerStatus{DeviceID: "a", Name: "phone", TunnelIP: netip.MustParseAddr("10.66.66.3"), LastHandshake: hs, Endpoint: netip.MustParseAddrPort("192.168.210.190:40000")}
	b := PeerStatus{DeviceID: "b", Name: "laptop", TunnelIP: netip.MustParseAddr("10.66.66.2"), Endpoint: netip.MustParseAddrPort("192.168.210.20:50000")}
	var round atomic.Int32
	done := make(chan struct{}, 2)
	check := func() int {
		peers := []PeerStatus{a, b} // b: no handshake yet at the first check
		if round.Add(1) > 1 {
			peers[1].LastHandshake = hs
		}
		defer func() { done <- struct{}{} }()
		return e.observePeers(peers)
	}
	e.watch.schedule(context.Background(), check)
	e.watch.schedule(context.Background(), check) // b's trigger, coalesced
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("re-check never ran")
		}
	}
	want := `engine: peer "phone" (10.66.66.3) handshake from 192.168.210.190:40000` + "\n" +
		`engine: peer "laptop" (10.66.66.2) handshake from 192.168.210.20:50000`
	if got := logs.text(); got != want {
		t.Fatalf("log:\n%s", got)
	}
}

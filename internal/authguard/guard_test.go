package authguard

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func fixture(now *time.Time) *Guard {
	return New(Config{
		Now: func() time.Time { return *now }, MaxPending: 5, MaxPerPeer: 2,
		Failures: 3, Window: time.Minute, Cooldown: 15 * time.Second,
	})
}

func take(t *testing.T, g *Guard, remote string, shared bool) *Ticket {
	t.Helper()
	slot, wait := g.Begin(remote, shared)
	if slot == nil || wait != 0 {
		t.Fatalf("unexpected rejection, retry %s", wait)
	}
	return slot
}

func TestGuardDirectAndSharedRecovery(t *testing.T) {
	now := time.Unix(1000, 0)
	g := fixture(&now)
	for _, addr := range []string{"[::ffff:192.0.2.1]:123", "192.0.2.1:445", "192.0.2.1"} {
		take(t, g, addr, false).Finish(Invalid)
		take(t, g, "192.0.2.1", true).Finish(Invalid)
	}
	for range 10 {
		if ticket, delay := g.Begin("192.0.2.1:567", false); ticket != nil || delay != 15*time.Second {
			t.Fatal("direct connection not in cooldown")
		}
	}
	if ticket, _ := g.Begin("192.0.2.1", true); ticket != nil {
		t.Fatal("shared source not throttled")
	}
	now = now.Add(probeInterval)
	take(t, g, "192.0.2.1", true).Finish(Success)
	if ticket, _ := g.Begin("192.0.2.1", true); ticket != nil {
		t.Fatal("additional shared request admitted without delay")
	}
	take(t, g, "192.0.2.2", false).Finish(Success)
	now = now.Add(15*time.Second - probeInterval)
	take(t, g, "192.0.2.1", false).Finish(Success)
	if s := g.Snapshot(); s.Failed != 6 || s.Throttled != 12 || s.Busy != 0 || s.Pending != 0 {
		t.Fatalf("wrong stats %+v", s)
	}
}

func TestGuardFailureWindowAndSpillover(t *testing.T) {
	now := time.Unix(1000, 0)
	g := fixture(&now)
	held := take(t, g, "192.0.2.1", false)
	for i := 1; i < maxPeers; i++ {
		take(t, g, fmt.Sprintf("2001:db8::%x", i), false).Finish(Invalid)
	}
	for i := 1; i <= 3; i++ {
		take(t, g, fmt.Sprintf("198.51.100.%d", i), false).Finish(Invalid)
	}
	if ticket, _ := g.Begin("198.51.100.5", false); ticket != nil || len(g.peers) != maxPeers {
		t.Fatal("unbounded failure map or new bucket admitted")
	}
	take(t, g, "127.0.0.1", true).Finish(Abandon)
	now = now.Add(time.Minute)
	take(t, g, "198.51.100.5", false).Finish(Invalid)
	if len(g.peers) != 2 || g.Snapshot().Pending != 1 {
		t.Fatal("sweep removed pending or retained expired entries")
	}
	held.Finish(Abandon)
	for range 2 {
		take(t, g, "198.51.100.5", false).Finish(Invalid)
		now = now.Add(time.Minute)
	}
	take(t, g, "198.51.100.5", false).Finish(Success)
	if len(g.peers) != 0 {
		t.Fatal("idle successful addresses retained")
	}
}

func TestGuardConcurrentCapacity(t *testing.T) {
	now := time.Unix(1000, 0)
	g := fixture(&now)
	slots := make(chan *Ticket, 80)
	var wg sync.WaitGroup
	for i := range cap(slots) {
		wg.Go(func() {
			if slot, _ := g.Begin(fmt.Sprintf("192.0.2.%d", i), false); slot != nil {
				slots <- slot
			}
		})
	}
	wg.Wait()
	close(slots)
	if got := g.Snapshot(); got.Pending != 5 || got.Busy != 75 {
		t.Fatalf("bad reservation counts %+v", got)
	}
	for slot := range slots {
		wg.Go(func() { slot.Finish(Invalid) })
		wg.Go(func() { slot.Finish(Invalid) })
	}
	wg.Wait()
	if s := g.Snapshot(); s.Pending != 0 || s.Failed != 5 {
		t.Fatalf("incorrect ticket release %+v", s)
	}
}

package console

import (
	"testing"
	"time"
)

func TestStatusHubRevisionCatchUpAndCapacity(t *testing.T) {
	h := newStatusHub()
	if h.Revision() != 0 {
		t.Fatalf("start revision %d", h.Revision())
	}
	ch, unsub := h.Subscribe()
	if ch == nil {
		t.Fatal("subscribe")
	}
	defer unsub()
	rev := h.Notify(statusKindState)
	if rev != 1 {
		t.Fatalf("rev %d", rev)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no wake")
	}
	events, got, ok := h.CatchUp(0)
	if !ok || got != 1 || len(events) != 1 || events[0].Revision != 1 {
		t.Fatalf("catch-up %#v rev=%d ok=%v", events, got, ok)
	}
	for i := 0; i < statusEventRing+5; i++ {
		h.Notify(statusKindPresence)
	}
	_, _, ok = h.CatchUp(1)
	if ok {
		t.Fatal("expected gap when since is older than the ring")
	}
	events, got, ok = h.CatchUp(h.Revision() - 2)
	if !ok || len(events) == 0 || got != h.Revision() {
		t.Fatalf("recent catch-up %#v rev=%d ok=%v", events, got, ok)
	}
	var unsubs []func()
	for i := 0; i < maxStatusSubscribers-1; i++ {
		c, u := h.Subscribe()
		if c == nil {
			t.Fatalf("sub %d", i)
		}
		unsubs = append(unsubs, u)
	}
	if c, _ := h.Subscribe(); c != nil {
		t.Fatal("expected capacity exhaustion")
	}
	for _, u := range unsubs {
		u()
	}
}

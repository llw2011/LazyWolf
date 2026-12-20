package engine

import (
	"testing"
	"time"
)

func TestPresenceObserveWakesOnSnapshotChange(t *testing.T) {
	p := &presenceWatch{}
	p.init()
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	hs := base
	if !p.observe([]PeerStatus{{DeviceID: "dev_a", LastHandshake: hs}}) {
		t.Fatal("first observation should change")
	}
	if len(p.last) != 1 {
		t.Fatalf("observed=%d", len(p.last))
	}
	if p.observe([]PeerStatus{{DeviceID: "dev_a", LastHandshake: hs}}) {
		t.Fatal("same handshake should not change")
	}

	ch, unsub := p.subscribe()
	if ch == nil {
		t.Fatal("subscribe")
	}
	defer unsub()
	if !p.observe([]PeerStatus{{DeviceID: "dev_a", LastHandshake: hs.Add(time.Minute)}}) {
		t.Fatal("new handshake should change")
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("expected wake on new handshake")
	}
	if !p.observe(nil) {
		t.Fatal("peer disappearing should change")
	}
	if len(p.last) != 0 {
		t.Fatalf("still observed: %#v", p.last)
	}
}

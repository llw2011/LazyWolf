package client

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestAutomaticForwardScope(t *testing.T) {
	p, _ := testProfile(t)
	auto := []Forward{mustForward(t, "0=10.66.67.2:80"), mustForward(t, "0=10.66.67.3:80")}
	if _, err := p.runAutoForwards(nil, auto, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.RunForwards(auto[:1], false); err == nil {
		t.Fatal("CLI forwards unexpectedly accept port zero")
	}
	for _, spec := range []string{
		"127.0.0.2:0=10.66.67.2:80", "0.0.0.0:0=10.66.67.2:80",
		"127.0.0.1:80=10.66.67.2:80", "0=10.99.0.1:80", "0=10.66.66.3:80",
	} {
		if _, err := p.runAutoForwards(nil, []Forward{mustForward(t, spec)}, true); err == nil {
			t.Errorf("unsafe automatic forward accepted: %s", spec)
		}
	}
	tooMany := make([]Forward, MaxForwards+1)
	for i := range tooMany {
		tooMany[i] = auto[0]
	}
	if _, err := p.runAutoForwards(nil, tooMany, false); err == nil {
		t.Fatal("automatic forwards bypassed session limit")
	}
}

func TestAutomaticForwardEventsAndCleanup(t *testing.T) {
	r := newE2E(t)
	p, s := r.profile(t)
	defer s.Zero()
	events := make(chan LiveStatus, 32)
	tn, err := StartTunnel(context.Background(), p, s, "", RunOptions{
		BindAddr: netip.MustParseAddr("127.0.0.1"), StatusDelay: time.Millisecond,
		AutoForwards: []Forward{mustForward(t, "0=10.66.67.2:80"), mustForward(t, "0=10.66.67.2:80"), mustForward(t, "udp:0=10.66.67.2:5353")},
		OnStatus: func(s LiveStatus) {
			select {
			case events <- s:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	addresses := tn.ListenAddrs()
	if len(addresses) != 3 || addresses[0] == addresses[1] {
		t.Fatal("automatic listeners were not independently assigned")
	}
	state := tn.Snapshot()
	for i, a := range addresses {
		if a.Addr() != netip.MustParseAddr("127.0.0.1") || a.Port() == 0 || state.Forwards[i].Listen != a.String() {
			t.Fatal("snapshot did not expose actual loopback listener")
		}
	}
	// A real TCP round trip uses the newly assigned listener through an
	// isolated WireGuard engine; no host routes or adapters are changed.
	c, err := net.DialTimeout("tcp4", addresses[0].String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(c, "desktop")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("desktop"))
	if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "desktop" {
		t.Fatalf("automatic TCP forward round trip failed: %v", err)
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case event := <-events:
			if len(event.Forwards) != 3 {
				t.Fatal("callback observed a partially initialized forward list")
			}
			if !event.Connected {
				continue
			}
			if err := tn.Close(); err != nil {
				t.Fatal(err)
			}
			if ln, err := net.Listen("tcp4", addresses[0].String()); err != nil {
				t.Fatalf("automatic listener was not released: %v", err)
			} else {
				ln.Close()
			}
			if pc, err := net.ListenPacket("udp4", addresses[2].String()); err != nil {
				t.Fatalf("automatic UDP listener was not released: %v", err)
			} else {
				pc.Close()
			}
			return
		case <-deadline.C:
			t.Fatal("no connected status event")
		}
	}
}

func TestStatusObserverMayCloseWriter(t *testing.T) {
	done := make(chan struct{})
	w := &statusWriter{delay: time.Millisecond, paused: true, build: func() LiveStatus { return LiveStatus{Schema: LiveSchema} }}
	w.observe = func(s LiveStatus) {
		w.close()
		close(done)
	}
	w.changed()
	w.mu.Lock()
	if w.timer != nil {
		t.Fatal("status timer started before listener publication")
	}
	w.mu.Unlock()
	w.start()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("observer deadlocked while closing")
	}
	w.changed()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		t.Fatal("closed writer scheduled a late event")
	}
}

func TestStatusObserverMayCloseTunnel(t *testing.T) {
	r := newE2E(t)
	p, s := r.profile(t)
	defer s.Zero()
	ready, done := make(chan struct{}), make(chan struct{})
	var tn *Tunnel
	var once sync.Once
	var err error
	tn, err = StartTunnel(context.Background(), p, s, "", RunOptions{
		BindAddr: netip.MustParseAddr("127.0.0.1"), StatusDelay: time.Millisecond,
		AutoForwards: []Forward{mustForward(t, "0=10.66.67.2:80")},
		OnStatus: func(LiveStatus) {
			<-ready
			once.Do(func() {
				_ = tn.Close()
				close(done)
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	close(ready)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("status observer deadlocked closing the tunnel")
	}
}

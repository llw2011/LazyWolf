package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock runs timers only when Advance is called, on the caller's
// goroutine.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
	armed  []time.Duration // every AfterFunc duration, in order
}

type fakeTimer struct {
	c       *fakeClock
	at      time.Time
	f       func()
	stopped bool
	fired   bool
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	c.armed = append(c.armed, d)
	return t
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.stopped && !t.fired
	t.stopped = true
	return was
}

// pending counts armed, unfired, unstopped timers.
func (c *fakeClock) pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			n++
		}
	}
	return n
}

// Advance moves time on and fires due timers in time order. Like
// time.AfterFunc, a stopped timer never fires; a fired callback runs even
// if Stop races it (the code under test must cope: see gen checks).
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !t.at.After(c.now) {
			t.fired = true
			due = append(due, t)
		}
	}
	c.mu.Unlock()
	sort.SliceStable(due, func(i, j int) bool { return due[i].at.Before(due[j].at) })
	for _, t := range due {
		t.f()
	}
}

// harness: fake resolver (name -> addr or error), fake apply/nudge.
type harness struct {
	m       *epManager
	clk     *fakeClock
	mu      sync.Mutex
	addrs   map[string]string
	fail    map[string]bool
	applied []string
	failSet error // apply fails with this
	local   []netip.Addr
	addrErr error
	nudges  int
	vlogs   []string
	logs    []string
	resolve []string
}

func newHarness(t *testing.T, eps ...string) *harness {
	t.Helper()
	h := &harness{clk: newFakeClock(), addrs: map[string]string{}, fail: map[string]bool{},
		local: []netip.Addr{netip.MustParseAddr("192.168.210.188"), netip.MustParseAddr("127.0.0.1")}}
	for i, ep := range eps {
		h.addrs[ep] = fmt.Sprintf("192.0.2.%d:51820", i+1)
	}
	h.m = newEPManager(eps, h.clk, nil, 0)
	h.m.resolve = func(ctx context.Context, ep string) (netip.AddrPort, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.resolve = append(h.resolve, ep)
		if h.fail[ep] {
			return netip.AddrPort{}, errors.New("no such host " + ep)
		}
		return netip.MustParseAddrPort(h.addrs[ep]), nil
	}
	h.m.apply = func(ap netip.AddrPort) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.failSet != nil {
			return h.failSet
		}
		h.applied = append(h.applied, ap.String())
		return nil
	}
	h.m.addrs = func() ([]netip.Addr, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return slices.Clone(h.local), h.addrErr
	}
	h.m.vlogf = func(f string, a ...any) { h.mu.Lock(); h.vlogs = append(h.vlogs, fmt.Sprintf(f, a...)); h.mu.Unlock() }
	h.m.nudge = func() { h.mu.Lock(); h.nudges++; h.mu.Unlock() }
	h.m.logf = func(f string, a ...any) { h.mu.Lock(); h.logs = append(h.logs, fmt.Sprintf(f, a...)); h.mu.Unlock() }
	if _, err := h.m.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.m.close)
	return h
}

func (h *harness) idx() int { return h.m.state().Index }

// setLocal replaces the local address list (as a NetSource would see it).
func (h *harness) setLocal(addrs ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.local = h.local[:0]
	for _, a := range addrs {
		h.local = append(h.local, netip.MustParseAddr(a))
	}
}

func TestBackoffSequenceAndCap(t *testing.T) {
	h := newHarness(t, "a:1", "b:1", "c:1")
	want := []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	for i, d := range want {
		h.m.failure()
		h.m.failure() // later failure lines ride on the armed timer
		if got := h.clk.armed[len(h.clk.armed)-1]; got != d || len(h.clk.armed) != i+1 {
			t.Fatalf("step %d: armed %v (all %v), want %v", i, got, h.clk.armed, d)
		}
		if s := h.m.state(); !s.Next.Equal(h.clk.Now().Add(d)) {
			t.Fatalf("step %d: next attempt %v", i, s.Next)
		}
		h.clk.Advance(d - time.Millisecond)
		if s := h.m.state(); s.Step != i {
			t.Fatalf("fired early at step %d", i)
		}
		h.clk.Advance(time.Millisecond)
		if s := h.m.state(); s.Step != i+1 || !s.Next.IsZero() {
			t.Fatalf("after step %d: %+v", i, s)
		}
	}
	// No failure, no timer: the backoff never re-arms itself.
	h.clk.Advance(time.Hour)
	if h.clk.pending() != 0 || len(h.clk.armed) != len(want) {
		t.Fatalf("self-armed timers: pending %d, armed %v", h.clk.pending(), h.clk.armed)
	}
}

func TestRotationOrderAndWrap(t *testing.T) {
	h := newHarness(t, "a:1", "b:1", "c:1")
	var order []int
	for range 7 {
		h.m.failure()
		h.clk.Advance(5 * time.Minute)
		order = append(order, h.idx())
	}
	if !slices.Equal(order, []int{2, 3, 1, 2, 3, 1, 2}) {
		t.Fatalf("rotation order %v", order)
	}
	if !slices.Equal(h.applied[:3], []string{"192.0.2.2:51820", "192.0.2.3:51820", "192.0.2.1:51820"}) {
		t.Fatalf("applied %v", h.applied)
	}
	if h.nudges != 0 {
		t.Fatal("backoff rotation nudged a handshake")
	}
	if !strings.Contains(h.logs[0], "client: endpoint a:1 (192.0.2.1:51820) -> b:1 (192.0.2.2:51820) (no handshake after 10s, next backoff 30s)") {
		t.Fatalf("log %q", h.logs[0])
	}
}

func TestRotationSwitchesTransportOnSameAddress(t *testing.T) {
	const direct = "home.example:51820"
	const alias = "alias.example:51820"
	const relay = "relay-tls://" + direct
	h := newHarness(t, direct, alias, relay)
	h.addrs[alias], h.addrs[relay] = h.addrs[direct], h.addrs[direct]
	var ipc []string
	h.m.apply = func(ap netip.AddrPort) error {
		ipc = append(ipc, endpointForIpc(h.m.applyingRaw, ap))
		return nil
	}
	for _, want := range []string{alias, relay, direct} {
		h.m.failure()
		h.clk.Advance(5 * time.Minute)
		if s := h.m.state(); s.Endpoint != want || s.Addr.String() != h.addrs[direct] {
			t.Fatalf("after rotation to %q: %+v", want, s)
		}
	}
	// The UDP alias did not require an IpcSet. Switching to TLS and then
	// back to UDP must write the marker and the numeric address in order.
	if !slices.Equal(ipc, []string{relay, h.addrs[direct]}) {
		t.Fatalf("endpoint writes: %v", ipc)
	}
}

func TestTransportOnlyChangeTracksAppliedEndpoint(t *testing.T) {
	const direct = "home.example:51820"
	const relay = "relay-tls://" + direct
	h := newHarness(t, direct, relay)
	h.addrs[relay] = h.addrs[direct]
	h.failSet = errors.New("ipc set failed")
	h.m.failure()
	h.clk.Advance(10 * time.Second)
	if s := h.m.state(); s.Endpoint != direct || s.Err == "" {
		t.Fatalf("failed transport change was committed: %+v", s)
	}
	h.m.apply = func(netip.AddrPort) error {
		h.m.handshake() // a newer event invalidates the switch during IpcSet
		return nil
	}
	h.m.failure()
	h.clk.Advance(30 * time.Second)
	if s := h.m.state(); s.Endpoint != relay || s.Step != 0 {
		t.Fatalf("completed transport change lost on reset: %+v", s)
	}
}

func TestRotationSkipsUnresolvable(t *testing.T) {
	h := newHarness(t, "a:1", "b:1", "c:1")
	h.fail["b:1"] = true
	h.m.failure()
	h.clk.Advance(10 * time.Second)
	if h.idx() != 3 {
		t.Fatalf("at #%d, want #3", h.idx())
	}
	// Everything unresolvable: stay put, report the error.
	h.fail["a:1"], h.fail["c:1"] = true, true
	h.m.failure()
	h.clk.Advance(30 * time.Second)
	if s := h.m.state(); s.Index != 3 || s.Err == "" || s.Addr.String() != "192.0.2.3:51820" {
		t.Fatalf("all failing: %+v", s)
	}
	// Re-resolve to a new address on the same name is applied.
	h.fail = map[string]bool{}
	h.addrs["a:1"] = "192.0.2.9:51820"
	h.m.failure()
	h.clk.Advance(time.Minute)
	if s := h.m.state(); s.Index != 1 || s.Err != "" || h.applied[len(h.applied)-1] != "192.0.2.9:51820" {
		t.Fatalf("after recovery: %+v %v", s, h.applied)
	}
}

func TestStartSkipsUnresolvable(t *testing.T) {
	clk := newFakeClock()
	m := newEPManager([]string{"a:1", "b:1"}, clk, nil, 0)
	defer m.close()
	m.resolve = func(_ context.Context, ep string) (netip.AddrPort, error) {
		if ep == "a:1" {
			return netip.AddrPort{}, errors.New("no")
		}
		return netip.MustParseAddrPort("192.0.2.2:1"), nil
	}
	if ap, err := m.start(context.Background()); err != nil || m.state().Index != 2 || ap.String() != "192.0.2.2:1" {
		t.Fatal(ap, err)
	}
	m.resolve = func(context.Context, string) (netip.AddrPort, error) { return netip.AddrPort{}, errors.New("none") }
	if _, err := m.start(context.Background()); err == nil {
		t.Fatal("start with no resolvable endpoint")
	}
}

func TestHandshakeResetsBackoff(t *testing.T) {
	h := newHarness(t, "a:1", "b:1")
	h.m.failure()
	h.clk.Advance(10 * time.Second)
	h.m.failure()
	h.clk.Advance(30 * time.Second)
	if s := h.m.state(); s.Step != 2 || s.Index != 1 {
		t.Fatalf("%+v", s)
	}
	h.m.failure() // arms 1m
	h.m.handshake()
	if h.clk.pending() != 0 {
		t.Fatal("handshake left the backoff timer armed")
	}
	h.clk.Advance(time.Hour)
	if s := h.m.state(); s.Step != 0 || s.Index != 1 || !s.Next.IsZero() || s.NextWait != 10*time.Second {
		t.Fatalf("after handshake: %+v", s)
	}
	h.m.failure()
	if d := h.clk.armed[len(h.clk.armed)-1]; d != 10*time.Second {
		t.Fatalf("first wait after reset %v", d)
	}
}

func TestStaleBackoffFireIgnored(t *testing.T) {
	// A timer that already fired (callback in flight) when a handshake
	// reset happened must not rotate.
	h := newHarness(t, "a:1", "b:1")
	h.m.failure()
	h.m.mu.Lock()
	g := h.m.gen
	h.m.mu.Unlock()
	h.m.handshake()
	h.m.backoffFired(g)
	if h.idx() != 1 || len(h.applied) != 0 {
		t.Fatal("stale backoff fire rotated")
	}
}

func TestNetChangeBackToFirst(t *testing.T) {
	h := newHarness(t, "a:1", "b:1", "c:1")
	h.m.failure()
	h.clk.Advance(10 * time.Second)
	h.m.failure()
	h.clk.Advance(30 * time.Second)
	h.m.failure() // armed 1m at #3
	if s := h.m.state(); s.Index != 3 || s.Step != 2 {
		t.Fatalf("%+v", s)
	}
	h.addrs["a:1"] = "192.0.2.7:51820" // re-resolve sees the new address
	h.setLocal("10.0.0.5")             // moved to another network
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	s := h.m.state()
	if s.Index != 1 || s.Step != 0 || !s.Next.IsZero() || s.Addr.String() != "192.0.2.7:51820" || h.nudges != 1 {
		t.Fatalf("after network change: %+v nudges %d", s, h.nudges)
	}
	if h.clk.pending() != 0 {
		t.Fatal("network change left the backoff armed")
	}
	if l := h.logs[len(h.logs)-1]; !strings.Contains(l, "-> a:1 (192.0.2.7:51820) (network change, backoff reset)") {
		t.Fatalf("log %q", l)
	}
	// Address set changed again, same endpoint and address: nudge, but
	// only the address-change line and no IpcSet.
	n, a := len(h.logs)+1, len(h.applied)
	h.setLocal("10.0.0.6")
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	if len(h.logs) != n || len(h.applied) != a || h.nudges != 2 {
		t.Fatalf("no-op network change: logs %v applied %v nudges %d", h.logs[n:], h.applied[a:], h.nudges)
	}
}

func TestNetChangeDebounce(t *testing.T) {
	h := newHarness(t, "a:1", "b:1")
	before := len(h.resolve)
	h.setLocal("10.0.0.5")
	for range 5 {
		h.m.netChange()
		h.clk.Advance(300 * time.Millisecond)
	}
	if h.nudges != 0 || len(h.resolve) != before {
		t.Fatal("debounce fired early")
	}
	h.clk.Advance(time.Second)
	if h.nudges != 1 || len(h.resolve) != before+1 {
		t.Fatalf("burst gave %d nudges, %d resolves", h.nudges, len(h.resolve)-before)
	}
	if n := len(h.clk.armed); n != 1 {
		t.Fatalf("burst armed %d timers", n)
	}
	h.setLocal("10.0.0.6")
	h.m.netChange() // a later change arms a new one
	h.clk.Advance(2 * time.Second)
	if h.nudges != 2 {
		t.Fatal("second change not handled")
	}
}

// Models the network callbacks before, during and after core startup. No
// sockets, VPN service or real device are involved.
func TestVersionedNetworkEventsAcrossStartup(t *testing.T) {
	for _, when := range []string{"none", "before-snapshot", "before-watch", "after-watch"} {
		t.Run(when, func(t *testing.T) {
			h := newHarness(t, "a:1")
			a := netip.MustParseAddr("10.0.0.2")
			p := NewPushNet([]netip.Addr{a})
			_, baseline, _ := p.Snapshot() // the preflight endpoint's version
			if when == "before-snapshot" {
				p.Set([]netip.Addr{a}) // physical network changed, same address
			}
			h.m.snapshot, h.m.initialRevision = p.Snapshot, &baseline
			if _, err := h.m.start(context.Background()); err != nil {
				t.Fatal(err)
			}
			if when == "before-watch" {
				p.Set([]netip.Addr{a})
			}
			stop, err := p.Watch(h.m.netChange)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			if when == "after-watch" {
				p.Set([]netip.Addr{a})
			}
			// Start always rechecks after Watch, closing the registration gap.
			h.m.netChange()
			before := len(h.resolve)
			h.addrs["a:1"] = "192.0.2.77:51820"
			h.clk.Advance(2 * time.Second)
			if when == "none" {
				if len(h.resolve) != before || h.nudges != 0 {
					t.Fatal("unchanged version re-resolved")
				}
			} else if len(h.resolve) != before+1 || h.nudges != 1 || h.m.state().Addr.String() != "192.0.2.77:51820" {
				t.Fatalf("event lost: resolves %v nudges %d status %+v", h.resolve, h.nudges, h.m.state())
			}
		})
	}
}

func TestVersionedOfflineDuringStartupAndRecovery(t *testing.T) {
	h := newHarness(t, "a:1")
	a := netip.MustParseAddr("10.0.0.2")
	p := NewPushNet([]netip.Addr{a})
	_, baseline, _ := p.Snapshot()
	p.Set(nil) // lost before core's own first network snapshot
	h.m.snapshot, h.m.initialRevision = p.Snapshot, &baseline
	if _, err := h.m.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	stop, err := p.Watch(h.m.netChange)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	h.m.netChange()
	before := len(h.resolve)
	h.clk.Advance(2 * time.Second)
	if !h.m.state().NoNetwork || len(h.resolve) != before {
		t.Fatal("offline startup did not pause retry")
	}
	p.Set([]netip.Addr{a})
	h.clk.Advance(2 * time.Second)
	if h.m.state().NoNetwork || len(h.resolve) != before+1 || h.nudges != 1 {
		t.Fatal("network return was not processed")
	}
}

func TestVersionedNetworkRevisionWrap(t *testing.T) {
	h := newHarness(t, "a:1")
	a := netip.MustParseAddr("10.0.0.2")
	p := NewPushNet([]netip.Addr{a})
	p.mu.Lock()
	p.revision = ^uint64(0)
	p.mu.Unlock()
	h.m.snapshot = p.Snapshot
	if _, err := h.m.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	stop, err := p.Watch(h.m.netChange)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	before := len(h.resolve)
	p.Set([]netip.Addr{a}) // revision wraps to zero, address unchanged
	h.clk.Advance(2 * time.Second)
	if len(h.resolve) != before+1 {
		t.Fatal("event lost at revision wrap")
	}
}

func TestNetworkSnapshotsCommitInReadOrder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		old, next   []netip.Addr
		wantOffline bool
	}{
		{"old-online-new-offline", []netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, true},
		{"old-offline-new-online", nil, []netip.Addr{netip.MustParseAddr("10.0.0.2")}, false},
		{"same-address-new-revision", []netip.Addr{netip.MustParseAddr("10.0.0.2")}, []netip.Addr{netip.MustParseAddr("10.0.0.2")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "a:1")
			p := NewPushNet([]netip.Addr{netip.MustParseAddr("192.168.210.188")})
			h.m.snapshot = p.Snapshot
			if _, err := h.m.start(context.Background()); err != nil {
				t.Fatal(err)
			}
			started, release := make(chan struct{}), make(chan struct{})
			secondStarted := make(chan struct{})
			done1, done2 := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			h.m.snapshot = func() ([]netip.Addr, uint64, error) {
				as, revision, err := p.Snapshot()
				if calls.Add(1) == 1 {
					close(started)
					<-release
				}
				return as, revision, err
			}
			p.Set(tc.old)
			go func() { defer close(done1); h.m.netFired() }()
			<-started
			p.Set(tc.next)
			go func() { close(secondStarted); defer close(done2); h.m.netFired() }()
			<-secondStarted
			// An unserialized implementation can finish the newer read while
			// the older one is blocked; let it do so before releasing it.
			select {
			case <-done2:
			case <-time.After(50 * time.Millisecond):
			}
			close(release)
			<-done1
			<-done2
			_, revision, _ := p.Snapshot()
			h.m.mu.Lock()
			gotRevision, offline := h.m.revision, h.m.offline
			h.m.mu.Unlock()
			if gotRevision != revision || offline != tc.wantOffline {
				t.Fatalf("revision %d want %d, offline %v want %v", gotRevision, revision, offline, tc.wantOffline)
			}
		})
	}
}

func TestCloseStopsEverything(t *testing.T) {
	h := newHarness(t, "a:1", "b:1")
	h.m.failure()
	h.m.netChange()
	if h.clk.pending() != 2 {
		t.Fatalf("pending %d", h.clk.pending())
	}
	h.m.close()
	if h.clk.pending() != 0 {
		t.Fatal("close left timers armed")
	}
	h.m.mu.Lock()
	g := h.m.gen
	h.m.mu.Unlock()
	// Fires that raced close (already dequeued) are no-ops, and nothing
	// re-arms after close.
	h.m.backoffFired(g)
	h.m.netFired()
	h.m.failure()
	h.m.netChange()
	h.clk.Advance(time.Hour)
	if len(h.applied) != 0 || h.nudges != 0 || h.clk.pending() != 0 {
		t.Fatalf("activity after close: applied %v nudges %d pending %d", h.applied, h.nudges, h.clk.pending())
	}
}

func TestCloseAbortsResolve(t *testing.T) {
	// close while a switch is resolving: the resolve sees ctx cancelled,
	// close waits for it, and nothing is applied afterwards.
	clk := newFakeClock()
	m := newEPManager([]string{"a:1", "b:1"}, clk, nil, 0)
	m.resolve = func(context.Context, string) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("192.0.2.1:1"), nil
	}
	if _, err := m.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	var resolved atomic.Bool
	m.resolve = func(ctx context.Context, _ string) (netip.AddrPort, error) {
		close(entered)
		<-ctx.Done()
		resolved.Store(true)
		return netip.AddrPort{}, ctx.Err()
	}
	var applied bool
	m.apply = func(netip.AddrPort) error { applied = true; return nil }
	m.failure()
	done := make(chan struct{})
	go func() { clk.Advance(10 * time.Second); close(done) }()
	<-entered
	m.close()
	if !resolved.Load() {
		t.Fatal("close returned before the switch finished")
	}
	<-done
	if applied {
		t.Fatal("applied after close")
	}
}

func TestNetEventAddressSetUnchanged(t *testing.T) {
	h := newHarness(t, "a:1", "b:1")
	// Roam to #2 with the backoff part-way up.
	h.m.failure()
	h.clk.Advance(10 * time.Second)
	h.m.failure() // armed 30s
	before := h.m.state()
	nLogs, nApplied, nResolve, nArmed := len(h.logs), len(h.applied), len(h.resolve), len(h.clk.armed)
	// Same addresses, other order, plus loopback, APIPA and a duplicate:
	// not a change (metric / connectivity / vEthernet noise).
	h.setLocal("127.0.0.1", "169.254.7.7", "192.168.210.188", "192.168.210.188")
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	after := h.m.state()
	if after.Index != 2 || after.Step != before.Step || !after.Next.Equal(before.Next) || h.nudges != 0 ||
		len(h.applied) != nApplied || len(h.resolve) != nResolve || len(h.logs) != nLogs {
		t.Fatalf("unchanged set moved things: %+v -> %+v nudges %d logs %v", before, after, h.nudges, h.logs[nLogs:])
	}
	if len(h.vlogs) != 1 || !strings.Contains(h.vlogs[0], "unchanged (192.168.210.188)") {
		t.Fatalf("verbose lines %q", h.vlogs)
	}
	// The armed backoff still fires as before (only the debounce armed meanwhile).
	if len(h.clk.armed) != nArmed+1 {
		t.Fatalf("armed %v", h.clk.armed)
	}
	h.clk.Advance(30 * time.Second)
	if h.idx() != 1 || h.m.state().Step != 2 {
		t.Fatalf("backoff lost: %+v", h.m.state())
	}
}

func TestNetEventSnapshotAcrossEvents(t *testing.T) {
	h := newHarness(t, "a:1", "b:1")
	step := func(want int, addrs ...string) {
		t.Helper()
		// Be on #2 so a "back to #1" is visible.
		if h.idx() != 2 {
			h.m.failure()
			h.clk.Advance(5 * time.Minute)
		}
		if h.idx() != 2 {
			t.Fatalf("setup: at #%d", h.idx())
		}
		n := h.nudges
		h.setLocal(addrs...)
		h.m.netChange()
		h.clk.Advance(2 * time.Second)
		if moved := h.nudges - n; moved != want {
			t.Fatalf("addrs %v: %d moves, want %d", addrs, moved, want)
		}
		if want == 1 && (h.idx() != 1 || h.m.state().Step != 0) {
			t.Fatalf("addrs %v: not back to #1 with reset: %+v", addrs, h.m.state())
		}
		if want == 0 && h.idx() != 2 {
			t.Fatalf("addrs %v: moved", addrs)
		}
	}
	step(1, "192.168.210.188", "172.20.0.1")  // vEthernet gained an address
	step(0, "172.20.0.1", "192.168.210.188")  // same set: snapshot was updated
	step(1, "192.168.210.188")                // lost it again
	step(0, "192.168.210.188", "169.254.1.1") // APIPA only: ignored
	step(0, "169.254.1.1")                    // no usable address: "no network", endpoint kept
	if !h.m.state().NoNetwork {
		t.Fatal("empty set did not enter no-network")
	}
	h.m.handshake()            // leave it (TestNoNetwork covers the details)
	step(1, "192.168.210.188") // back
	// Unreadable: treated as a change; the snapshot stays the last good one.
	h.addrErr = errors.New("boom")
	step(1, "192.168.210.188")
	h.addrErr = nil
	step(0, "192.168.210.188")
}

func TestApplyFailureKeepsEndpoint(t *testing.T) {
	h := newHarness(t, "a:1", "b:1")
	h.failSet = errors.New("ipc set failed")
	h.m.failure()
	h.clk.Advance(10 * time.Second)
	s := h.m.state()
	if s.Index != 1 || s.Addr.String() != "192.0.2.1:51820" || !strings.Contains(s.Err, "set endpoint b:1 (192.0.2.2:51820): ipc set failed") {
		t.Fatalf("after failed apply: %+v", s)
	}
	if l := h.logs[len(h.logs)-1]; !strings.Contains(l, "staying on a:1 (192.0.2.1:51820)") {
		t.Fatalf("log %q", l)
	}
	// Next step retries #2 and commits it once IpcSet works.
	h.failSet = nil
	h.m.failure()
	h.clk.Advance(30 * time.Second)
	s = h.m.state()
	if s.Index != 2 || s.Addr.String() != "192.0.2.2:51820" || s.Err != "" || h.applied[len(h.applied)-1] != "192.0.2.2:51820" {
		t.Fatalf("after retry: %+v %v", s, h.applied)
	}
}

func TestNoNetworkPausesBackoff(t *testing.T) {
	h := newHarness(t, "a:1", "b:1", "c:1")
	h.m.failure()
	h.clk.Advance(10 * time.Second) // at #2, step 1
	h.m.failure()                   // armed 30s
	nApplied, nResolve := len(h.applied), len(h.resolve)
	h.setLocal("127.0.0.1", "169.254.3.3") // cable out: only loopback and APIPA left
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	s := h.m.state()
	if !s.NoNetwork || s.Index != 2 || s.Step != 0 || !s.Next.IsZero() || h.clk.pending() != 0 || h.nudges != 0 {
		t.Fatalf("entering no-network: %+v pending %d nudges %d", s, h.clk.pending(), h.nudges)
	}
	if l := h.logs[len(h.logs)-1]; !strings.Contains(l, "(192.168.210.188 -> none): no network; endpoint kept, backoff paused") {
		t.Fatalf("log %q", l)
	}
	// Failure lines arm nothing: no rotation, no resolve.
	for range 5 {
		h.m.failure()
		h.clk.Advance(5 * time.Minute)
	}
	if h.clk.pending() != 0 || len(h.applied) != nApplied || len(h.resolve) != nResolve || h.idx() != 2 {
		t.Fatalf("activity with no network: pending %d applied %v resolves %d at #%d", h.clk.pending(), h.applied, len(h.resolve)-nResolve, h.idx())
	}
	// Still empty: an unchanged event, nothing happens.
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	if !h.m.state().NoNetwork || h.nudges != 0 {
		t.Fatal("unchanged empty set left no-network")
	}
	// An address returns: a normal change, back to #1, reset, nudge.
	h.setLocal("10.1.2.3")
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	s = h.m.state()
	if s.NoNetwork || s.Index != 1 || s.Step != 0 || h.nudges != 1 || h.applied[len(h.applied)-1] != "192.0.2.1:51820" {
		t.Fatalf("network back: %+v nudges %d applied %v", s, h.nudges, h.applied)
	}
	if l := h.logs[len(h.logs)-2]; !strings.Contains(l, "(none -> 10.1.2.3)") {
		t.Fatalf("log %q", h.logs)
	}
	// And failures arm the backoff again.
	h.m.failure()
	if h.clk.pending() != 1 || h.clk.armed[len(h.clk.armed)-1] != 10*time.Second {
		t.Fatalf("backoff after no-network: pending %d armed %v", h.clk.pending(), h.clk.armed)
	}
}

func TestNoNetworkEndsOnHandshakeOrUnreadable(t *testing.T) {
	h := newHarness(t, "a:1", "b:1")
	h.setLocal()
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	if !h.m.state().NoNetwork {
		t.Fatal("not in no-network")
	}
	h.m.handshake() // traffic works after all
	if h.m.state().NoNetwork {
		t.Fatal("handshake did not end no-network")
	}
	h.m.failure()
	if h.clk.pending() != 1 {
		t.Fatal("failure after handshake armed nothing")
	}
	// Empty again, then an unreadable set: treated as a change.
	h.m.handshake()
	h.m.netChange()
	h.clk.Advance(2 * time.Second) // set still empty: unchanged since the last read
	h.setLocal("10.0.0.1")
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	h.setLocal()
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	if !h.m.state().NoNetwork {
		t.Fatal("second empty set not no-network")
	}
	n := h.nudges
	h.addrErr = errors.New("boom")
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	if s := h.m.state(); s.NoNetwork || h.nudges != n+1 || s.Index != 1 {
		t.Fatalf("unreadable set: %+v nudges %d", s, h.nudges-n)
	}
}

func TestNoNetworkNotAtStart(t *testing.T) {
	clk := newFakeClock()
	m := newEPManager([]string{"a:1", "b:1"}, clk, nil, 0)
	defer m.close()
	m.addrs = func() ([]netip.Addr, error) { return nil, nil }
	m.resolve = func(context.Context, string) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("127.0.0.1:1"), nil
	}
	if _, err := m.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.failure()
	if m.state().NoNetwork || clk.pending() != 1 {
		t.Fatal("an empty set at start paused the backoff")
	}
}

// A reset or Close can race a device IpcSet that has already started.
// A successful IpcSet still changed the actual peer endpoint, but an old
// attempt must not nudge a handshake or overwrite a later error state.
func TestApplyCompletingAfterNetworkResetOrClose(t *testing.T) {
	for _, tc := range []struct {
		name       string
		close      bool
		applyError bool
	}{
		{"offline_success", false, false},
		{"offline_error", false, true},
		{"close_success", true, false},
		{"close_error", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "a:1")
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			const newEndpoint = "192.0.2.77:51820"
			h.mu.Lock()
			h.addrs["a:1"] = newEndpoint
			h.mu.Unlock()
			var applied netip.AddrPort
			h.m.apply = func(ap netip.AddrPort) error {
				close(entered)
				<-release
				if tc.applyError {
					return errors.New("obsolete apply failure")
				}
				applied = ap
				return nil
			}
			h.setLocal("192.168.210.201")
			go func() { defer close(done); h.m.netFired() }()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("apply did not start")
			}
			closed := make(chan struct{})
			if tc.close {
				go func() { defer close(closed); h.m.close() }()
				select {
				case <-h.m.ctx.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("close did not cancel the session")
				}
			} else {
				h.setLocal()
				h.m.netFired()
				if !h.m.state().NoNetwork {
					t.Fatal("offline event was not processed while apply was blocked")
				}
			}
			h.m.mu.Lock()
			h.m.err = "newer state"
			h.m.mu.Unlock()
			unblock()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("switch did not finish")
			}
			if tc.close {
				select {
				case <-closed:
				case <-time.After(5 * time.Second):
					t.Fatal("close did not finish")
				}
			}
			state := h.m.state()
			h.mu.Lock()
			nudges := h.nudges
			h.mu.Unlock()
			if nudges != 0 {
				t.Errorf("old switch nudged after reset/close: %d", nudges)
			}
			if state.Err != "newer state" {
				t.Errorf("old switch overwrote newer error state: %q", state.Err)
			}
			if tc.applyError {
				if applied.IsValid() || state.Addr.String() != "192.0.2.1:51820" {
					t.Errorf("failed apply changed endpoint: applied=%v state=%+v", applied, state)
				}
			} else if applied.String() != newEndpoint || state.Addr != applied {
				t.Errorf("state must reflect the endpoint actually applied: applied=%v state=%+v", applied, state)
			}
		})
	}
}

// An event may commit after an earlier generation checks its state but before
// its nudge runs. Block the log call between those two steps to force that
// ordering without sleeping or relying on network operations.
func TestNoNudgeWhenLogIsDelayedPastOfflineOrClose(t *testing.T) {
	for _, tc := range []struct {
		name  string
		close bool
	}{
		{"offline_after_apply", false},
		{"close_after_apply", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "a:1")
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			h.mu.Lock()
			h.addrs["a:1"] = "192.0.2.77:51820"
			h.mu.Unlock()
			h.m.logf = func(format string, _ ...any) {
				if strings.HasPrefix(format, "client: endpoint %s (%s) ->") {
					close(entered)
					<-release
				}
			}
			h.setLocal("192.168.210.201")
			go func() { defer close(done); h.m.netFired() }()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("switch did not reach the pre-nudge log")
			}
			closed := make(chan struct{})
			if tc.close {
				go func() { defer close(closed); h.m.close() }()
				select {
				case <-h.m.ctx.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("close did not cancel the session")
				}
			} else {
				h.setLocal()
				h.m.netFired()
				if !h.m.state().NoNetwork {
					t.Fatal("offline event was not processed")
				}
			}
			unblock()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("switch did not finish")
			}
			if tc.close {
				select {
				case <-closed:
				case <-time.After(5 * time.Second):
					t.Fatal("close did not finish")
				}
			}
			h.mu.Lock()
			nudges := h.nudges
			h.mu.Unlock()
			if nudges != 0 {
				t.Errorf("old switch nudged after offline/close was committed: %d", nudges)
			}
		})
	}
}

// A network-triggered lookup failure must not discard the existing endpoint
// or require a polling timer. Nudging it once gives wireguard-go a chance to
// produce the handshake-failure event that drives the existing backoff.
func TestNetworkResolveFailureNudgesExistingEndpointOnce(t *testing.T) {
	h := newHarness(t, "a:1")
	h.fail["a:1"] = true
	h.setLocal("192.168.210.189")
	h.m.netChange()
	h.clk.Advance(2 * time.Second)
	state := h.m.state()
	if state.Err == "" || state.Addr.String() != "192.0.2.1:51820" || state.Index != 1 {
		t.Fatalf("failed lookup lost its previous endpoint or error: %+v", state)
	}
	if h.nudges != 1 || h.clk.pending() != 0 {
		t.Fatalf("network event should nudge once without scheduling a retry: nudges=%d pending=%d", h.nudges, h.clk.pending())
	}

	// There is no periodic DNS retry: only a later handshake-failure event
	// can arm the existing one-shot backoff.
	h.clk.Advance(time.Minute)
	if len(h.resolve) != 2 || h.nudges != 1 || h.clk.pending() != 0 {
		t.Fatalf("unexpected activity without an event: resolves=%v nudges=%d pending=%d", h.resolve, h.nudges, h.clk.pending())
	}
	h.fail["a:1"] = false
	h.addrs["a:1"] = "192.0.2.9:51820"
	h.m.failure()
	if h.clk.pending() != 1 {
		t.Fatalf("handshake failure did not arm one backoff: %d", h.clk.pending())
	}
	h.clk.Advance(10 * time.Second)
	state = h.m.state()
	if state.Err != "" || state.Addr.String() != "192.0.2.9:51820" || h.nudges != 1 || h.clk.pending() != 0 {
		t.Fatalf("event-driven retry did not recover: state=%+v nudges=%d pending=%d", state, h.nudges, h.clk.pending())
	}
}

// The failure may be logged through a slow sink after the generation check.
// A later offline/close transition must invalidate the pending nudge.
func TestFailedNetworkLookupDoesNotNudgeAfterBlockedLog(t *testing.T) {
	for _, reason := range []string{"offline", "close"} {
		t.Run(reason, func(t *testing.T) {
			h := newHarness(t, "a:1")
			h.fail["a:1"] = true
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			h.m.logf = func(format string, _ ...any) {
				if strings.Contains(format, "no endpoint resolves") {
					close(entered)
					<-release
				}
			}
			h.setLocal("192.168.210.189")
			h.m.netChange()
			done := make(chan struct{})
			go func() { h.clk.Advance(2 * time.Second); close(done) }()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("failure log did not start")
			}
			var closeDone chan struct{}
			switch reason {
			case "offline":
				h.setLocal()
				h.m.netChange()
				h.clk.Advance(2 * time.Second)
				if !h.m.state().NoNetwork {
					t.Fatal("offline event did not commit")
				}
			case "close":
				closeDone = make(chan struct{})
				go func() { h.m.close(); close(closeDone) }()
				select {
				case <-h.m.ctx.Done(): // close sets closed before cancelling
				case <-time.After(5 * time.Second):
					t.Fatal("close did not start")
				}
			}
			unblock()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("network callback did not finish")
			}
			if closeDone != nil {
				select {
				case <-closeDone:
				case <-time.After(5 * time.Second):
					t.Fatal("close did not finish")
				}
			}
			h.mu.Lock()
			nudges := h.nudges
			h.mu.Unlock()
			if nudges != 0 {
				t.Fatalf("%s while logging caused %d stale nudges", reason, nudges)
			}
		})
	}
}

// A lookup that becomes stale while blocked may not nudge when it returns.
func TestFailedNetworkLookupDoesNotNudgeAfterSupersedingEvent(t *testing.T) {
	for _, reason := range []string{"offline", "handshake", "close"} {
		t.Run(reason, func(t *testing.T) {
			h := newHarness(t, "a:1")
			entered := make(chan struct{})
			release := make(chan struct{})
			h.m.resolve = func(ctx context.Context, _ string) (netip.AddrPort, error) {
				close(entered)
				select {
				case <-release:
					return netip.AddrPort{}, errors.New("synthetic DNS failure")
				case <-ctx.Done():
					return netip.AddrPort{}, ctx.Err()
				}
			}
			h.setLocal("192.168.210.189")
			h.m.netChange()
			done := make(chan struct{})
			go func() { h.clk.Advance(2 * time.Second); close(done) }()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("network lookup did not start")
			}
			switch reason {
			case "offline":
				h.setLocal()
				h.m.netChange()
				h.clk.Advance(2 * time.Second)
				if !h.m.state().NoNetwork {
					t.Fatal("offline event did not commit")
				}
				close(release)
			case "handshake":
				h.m.handshake()
				close(release)
			case "close":
				h.m.close() // Cancels the resolver and waits for its callback.
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("lookup callback did not finish")
			}
			h.mu.Lock()
			nudges := h.nudges
			h.mu.Unlock()
			if nudges != 0 {
				t.Fatalf("%s lookup caused %d stale nudges", reason, nudges)
			}
		})
	}
}

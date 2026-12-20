package tunnel

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Endpoint selection, backoff and re-resolve (client-design.md section 5).
//
// Nothing here polls. Every timer is one-shot and armed only by an event:
//   - a wireguard-go handshake failure line (retry or give-up) arms the
//     backoff timer when none is armed; when it fires the client rotates
//     to the next endpoint, re-resolves it and sets it with IpcSet;
//   - a handshake response resets the backoff (and disarms the timer);
//   - a network change arms a ~2 s debounce timer. For a plain NetSource it
//     acts only when the local IPv4 address set changed; a versioned source
//     also acts on a changed event revision, even if the IPs are unchanged.
//     The client goes back to endpoint #1, re-resolves it, resets the backoff
//     and nudges a handshake. Unchanged snapshots do nothing;
//   - a change to an empty address set (cable out, Wi-Fi off, airplane
//     mode, Android onLost) enters the "no network" state instead: the
//     backoff is disarmed and failure lines arm nothing (no rotation, no
//     resolve) until the set is non-empty again, which is a normal change
//     (back to #1, backoff reset), or a handshake response arrives. An
//     empty set at start does not enter it: only an event does.
// No timer callback arms a timer itself.

// defaultBackoff is the schedule: 10s, 30s, 1m, then doubling, capped at
// 5m (the last entry repeats).
var defaultBackoff = []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute}

// defaultNetDebounce coalesces a burst of network-change notifications.
const defaultNetDebounce = 2 * time.Second

// Clock abstracts time.AfterFunc (tests inject a fake one). Timers are
// one-shot: a callback never re-arms itself.
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) Timer
}

// Timer is a one-shot timer from Clock.AfterFunc.
type Timer interface{ Stop() bool }

type realClock struct{}

func (realClock) Now() time.Time                            { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// epManager owns the endpoint choice of a running tunnel.
type epManager struct {
	eps             []string
	clk             Clock
	resolve         func(ctx context.Context, ep string) (netip.AddrPort, error)
	apply           func(netip.AddrPort) error // IpcSet endpoint= (never keys)
	applyingRaw     string                     // eps[j] being applied; set before apply, read by apply
	nudge           func()                     // prompt a handshake now
	logf            func(string, ...any)
	vlogf           func(string, ...any) // -verbose only
	changed         func()               // state changed (status sink)
	addrs           func() ([]netip.Addr, error)
	snapshot        func() ([]netip.Addr, uint64, error) // optional atomic versioned snapshot
	initialRevision *uint64                              // optional baseline for externally pre-resolved endpoints
	steps           []time.Duration
	debounce        time.Duration

	ctx    context.Context // cancelled by close: aborts a resolve
	cancel context.CancelFunc

	opMu    sync.Mutex     // serialises switches (resolve + apply)
	netMu   sync.Mutex     // serialises network snapshots and their commits
	running sync.WaitGroup // timer callbacks in flight

	mu         sync.Mutex
	closed     bool
	idx        int            // endpoint in use (index into eps)
	addr       netip.AddrPort // address set in wireguard-go
	err        string         // last resolve failure, "" after a success
	step       int            // backoff steps taken since the last reset
	gen        uint64         // bumped by resets; stale timer fires are ignored
	backoff    Timer
	next       time.Time // when backoff fires (zero = not armed)
	netTimer   Timer
	netEvents  int    // raw notifications (tests, status)
	snap       string // local IPv4 address set at start / last change
	snapOK     bool   // snap was read successfully
	revision   uint64 // last processed versioned event
	revisionOK bool
	offline    bool // "no network": the set changed to empty
}

func newEPManager(eps []string, clk Clock, steps []time.Duration, debounce time.Duration) *epManager {
	if clk == nil {
		clk = realClock{}
	}
	if len(steps) == 0 {
		steps = defaultBackoff
	}
	if debounce <= 0 {
		debounce = defaultNetDebounce
	}
	m := &epManager{eps: eps, clk: clk, steps: steps, debounce: debounce,
		apply: func(netip.AddrPort) error { return nil }, nudge: func() {}, logf: func(string, ...any) {}, vlogf: func(string, ...any) {},
		changed: func() {}, addrs: func() ([]netip.Addr, error) { return nil, nil }}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	return m
}

func (m *epManager) wait(step int) time.Duration {
	return m.steps[min(step, len(m.steps)-1)]
}

// start picks the first endpoint (from #1) that resolves; the caller puts
// the address into the initial device configuration.
func (m *epManager) start(ctx context.Context) (netip.AddrPort, error) {
	if s, revision, versioned, err := m.networkSnapshot(); err == nil {
		m.mu.Lock()
		m.snap, m.snapOK = s, true
		if versioned {
			if m.initialRevision != nil {
				revision = *m.initialRevision
			}
			m.revision, m.revisionOK = revision, true
		}
		m.mu.Unlock()
	}
	var firstErr error
	for i, ep := range m.eps {
		ap, err := m.resolve(ctx, ep)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if len(m.eps) > 1 {
				m.logf("client: endpoint %s: %v; trying the next one", ep, err)
			}
			continue
		}
		m.mu.Lock()
		m.idx, m.addr = i, ap
		m.mu.Unlock()
		return ap, nil
	}
	return netip.AddrPort{}, firstErr
}

// state fills the endpoint part of State.
func (m *epManager) state() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return State{Index: m.idx + 1, Count: len(m.eps), Endpoint: m.eps[m.idx], Addr: m.addr, Err: m.err,
		Step: m.step, Next: m.next, NextWait: m.wait(m.step), NoNetwork: m.offline}
}

// currentEndpoint returns the endpoint string at the current index.
func (m *epManager) currentEndpoint() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.idx < 0 || m.idx >= len(m.eps) {
		return ""
	}
	return m.eps[m.idx]
}

// handshake: a handshake response arrived. Reset the backoff, stay here.
// It also proves the network works: "no network" ends.
func (m *epManager) handshake() {
	m.mu.Lock()
	reset := m.step != 0 || m.backoff != nil || m.offline
	m.offline = false
	m.resetLocked()
	m.mu.Unlock()
	if reset {
		m.changed()
	}
}

func (m *epManager) resetLocked() {
	m.gen++
	m.step = 0
	m.next = time.Time{}
	if m.backoff != nil {
		m.backoff.Stop()
		m.backoff = nil
	}
}

// failure: a handshake retry or give-up line. Arms the backoff timer for
// the current step unless it is armed already (later lines ride along).
// With no network nothing is armed: rotating cannot help.
func (m *epManager) failure() {
	m.mu.Lock()
	if m.closed || m.backoff != nil || m.offline {
		m.mu.Unlock()
		return
	}
	d := m.wait(m.step)
	g := m.gen
	m.next = m.clk.Now().Add(d)
	m.backoff = m.clk.AfterFunc(d, func() { m.backoffFired(g) })
	m.mu.Unlock()
	m.changed()
}

// netChange: a raw network notification. Arms the debounce timer unless
// it is armed already. Must not block (called from an OS callback).
func (m *epManager) netChange() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.netEvents++
	if m.closed || m.netTimer != nil {
		return
	}
	m.netTimer = m.clk.AfterFunc(m.debounce, m.netFired)
}

// enter registers a running timer callback; false once closed.
func (m *epManager) enter() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	m.running.Add(1)
	return true
}

func (m *epManager) backoffFired(g uint64) {
	if !m.enter() {
		return
	}
	defer m.running.Done()
	m.mu.Lock()
	if g != m.gen { // reset after this timer was armed
		m.mu.Unlock()
		return
	}
	m.backoff = nil
	m.next = time.Time{}
	from := m.idx
	waited := m.wait(m.step)
	m.step++
	m.mu.Unlock()
	m.switchTo(from+1, g, fmt.Sprintf("no handshake after %s", waited), false)
}

func (m *epManager) netFired() {
	if !m.enter() {
		return
	}
	defer m.running.Done()
	m.mu.Lock()
	m.netTimer = nil
	m.mu.Unlock()
	// More events may arm a second timer while this callback is executing.
	// Serialize the snapshot and its state update, so an older slow read
	// cannot overwrite a newer snapshot (including after revision wrap).
	m.netMu.Lock()
	cur, revision, versioned, err := m.networkSnapshot() // outside mu: a system call
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		m.netMu.Unlock()
		return
	}
	old, oldOK := m.snap, m.snapOK
	oldRevision, oldRevisionOK := m.revision, m.revisionOK
	if err == nil {
		m.snap, m.snapOK = cur, true
		if versioned {
			m.revision, m.revisionOK = revision, true
		}
	}
	// An unreadable set (now or at the last read) counts as a change: we
	// cannot tell, and a missed change is worse than one return to #1.
	if err == nil && oldOK && cur == old && (!versioned || oldRevisionOK && revision == oldRevision) {
		m.mu.Unlock()
		m.netMu.Unlock()
		m.vlogf("client: network event, local IPv4 addresses unchanged (%s); endpoint kept", showSet(cur))
		return
	}
	m.resetLocked()
	if err == nil && cur == "" {
		// No network: disarm the backoff (done by resetLocked), keep the
		// endpoint, rotate nothing until an address returns.
		m.offline = true
		m.mu.Unlock()
		m.netMu.Unlock()
		m.logf("client: local IPv4 addresses changed (%s -> none): no network; endpoint kept, backoff paused until an address returns", showSet(old))
		m.changed()
		return
	}
	m.offline = false
	g := m.gen
	m.mu.Unlock()
	m.netMu.Unlock()
	if err != nil {
		m.logf("client: network change, local addresses unreadable (%v); back to endpoint #1", err)
	} else {
		m.logf("client: local IPv4 addresses changed (%s -> %s)", showSet(old), cur)
	}
	m.switchTo(0, g, "network change", true)
}

func showSet(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// addrSet is this PC's IPv4 address set, sorted, as "a,b,c" ("" = none).
// Loopback, link-local (169.254/16, APIPA: appears while DHCP is
// pending and on disconnected adapters), unspecified and multicast
// addresses are left out: they never carry the route to a server, and
// APIPA comes and goes with cable/Wi-Fi flaps that a real change will
// follow anyway. Virtual adapters (WSL / Hyper-V vEthernet) do count when
// they gain or lose an address: no address-only rule can tell them
// apart, and that costs at most one return to #1 when WSL starts.
func (m *epManager) networkSnapshot() (string, uint64, bool, error) {
	var as []netip.Addr
	var revision uint64
	var err error
	versioned := m.snapshot != nil
	if versioned {
		as, revision, err = m.snapshot()
	} else {
		as, err = m.addrs()
	}
	if err != nil {
		return "", 0, versioned, err
	}
	keep := NormalizeAddrs(as)
	var b strings.Builder
	for i, a := range keep {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(a.String())
	}
	return b.String(), revision, versioned, nil
}

// NormalizeAddrs keeps the addresses that can carry the route to a
// server (see addrSet): IPv4 (IPv4-mapped IPv6 unmapped), no loopback,
// link-local, unspecified or multicast; sorted, duplicates removed.
// Platforms that pass addresses in (Android) filter first; this is the
// second, authoritative pass.
func NormalizeAddrs(as []netip.Addr) []netip.Addr {
	keep := make([]netip.Addr, 0, len(as))
	for _, a := range as {
		a = a.Unmap()
		if !a.Is4() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
			continue
		}
		keep = append(keep, a)
	}
	slices.SortFunc(keep, netip.Addr.Compare)
	return slices.Compact(keep)
}

// switchTo resolves endpoints from index start on (wrapping) and uses the
// first that resolves. Aborted when a reset (gen) or close intervened.
func (m *epManager) switchTo(start int, g uint64, cause string, nudge bool) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	n := len(m.eps)
	var (
		j    = -1
		ap   netip.AddrPort
		errs []string
	)
	for i := range n {
		k := (start + i) % n
		a, err := m.resolve(m.ctx, m.eps[k])
		if err == nil {
			j, ap = k, a
			break
		}
		errs = append(errs, err.Error())
		if m.ctx.Err() != nil {
			return
		}
	}
	m.mu.Lock()
	if m.closed || m.gen != g {
		m.mu.Unlock()
		return
	}
	if j < 0 {
		m.err = errs[0]
		oldAddr := m.addr
		// A network event may have invalidated a previous handshake even if
		// DNS is temporarily unavailable. Try the last working endpoint once;
		// future retry still requires a handshake or network event.
		tryOldEndpoint := nudge && !m.offline
		m.mu.Unlock()
		m.logf("client: %s: no endpoint resolves (%s); staying on %s", cause, errs[0], oldAddr)
		if tryOldEndpoint {
			m.nudgeIfCurrent(g)
		}
		m.changed()
		return
	}
	oldIdx, oldAddr := m.idx, m.addr
	nextWait := m.wait(m.step)
	m.mu.Unlock()
	// UDP and the TLS relay can share a numeric host and port. WireGuard
	// must still replace its endpoint when the bind's transport changes.
	needsApply := ap != oldAddr || IsRelayTLSEndpoint(m.eps[j]) != IsRelayTLSEndpoint(m.eps[oldIdx])
	// Not under mu: IpcSet makes wireguard-go log, which reaches observe.
	// The new endpoint is committed only once wireguard-go has it; on a
	// failure the state keeps describing what the device really uses.
	if needsApply {
		// apply reads applyingRaw so a relay-tls:// marker is written or
		// cleared for the endpoint being applied, not the previous index.
		m.applyingRaw = m.eps[j]
		if err := m.apply(ap); err != nil {
			msg := fmt.Sprintf("set endpoint %s (%s): %v", m.eps[j], ap, err)
			m.mu.Lock()
			current := !m.closed && m.gen == g && !m.offline
			if current {
				m.err = msg
			}
			m.mu.Unlock()
			if !current {
				return
			}
			m.logf("client: %s; staying on %s (%s)", msg, m.eps[oldIdx], oldAddr)
			m.changed()
			return
		}
	}
	m.mu.Lock()
	current := !m.closed && m.gen == g && !m.offline
	// IpcSet may have completed while a newer network event was handled.
	// Record a successful device change even if the request is now stale,
	// but never replace the newer error or nudge for an obsolete request.
	if current || needsApply {
		m.idx, m.addr = j, ap
	}
	if current {
		m.err = ""
	}
	closed := m.closed
	m.mu.Unlock()
	if !current {
		if needsApply && !closed {
			m.changed()
		}
		return
	}
	moved := j != oldIdx || ap != oldAddr
	switch {
	case nudge && moved:
		m.logf("client: endpoint %s (%s) -> %s (%s) (%s, backoff reset)", m.eps[oldIdx], oldAddr, m.eps[j], ap, cause)
	case nudge:
		// A network change that left the endpoint as it was: quiet.
	case moved:
		m.logf("client: endpoint %s (%s) -> %s (%s) (%s, next backoff %s)", m.eps[oldIdx], oldAddr, m.eps[j], ap, cause, nextWait)
	default:
		m.logf("client: endpoint %s (%s) re-resolved, unchanged (%s, next backoff %s)", m.eps[j], ap, cause, nextWait)
	}
	if nudge {
		m.nudgeIfCurrent(g)
	}
	m.changed()
}

// nudge may synchronously enter WireGuard's logging callbacks and send on a
// socket. Do not hold mu over it. This last check drops work already made
// stale, but a network event or close can still race after the check; close
// waits for the enclosing callback before returning.
func (m *epManager) nudgeIfCurrent(g uint64) {
	m.mu.Lock()
	current := !m.closed && !m.offline && m.gen == g
	m.mu.Unlock()
	if current {
		m.nudge()
	}
}

// close disarms both timers, aborts a resolve in progress and waits for
// running callbacks: nothing fires or calls apply after it returns.
func (m *epManager) close() {
	m.mu.Lock()
	m.closed = true
	if m.backoff != nil {
		m.backoff.Stop()
		m.backoff = nil
	}
	if m.netTimer != nil {
		m.netTimer.Stop()
		m.netTimer = nil
	}
	m.next = time.Time{}
	m.mu.Unlock()
	m.cancel()
	m.running.Wait()
}

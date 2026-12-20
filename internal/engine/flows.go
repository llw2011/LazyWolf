package engine

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"lazywolf/internal/store"
)

// flow is one live proxied TCP connection or UDP association, registered
// under its device so revocation can close it.
type flow struct {
	dev             string // device ID
	devName         string
	svc             string // service ID; "" for DNS
	svcName         string
	grantGeneration uint64
	dial            string // service target dialed (host:port); a changed target closes the flow
	proto           store.Proto
	httpCompat      bool
	src             netip.Addr
	dst             netip.Addr
	port            uint16
	start           time.Time

	closeOnce   sync.Once
	closeFn     func() // closes both legs
	removeOnce  sync.Once
	killed      atomic.Bool
	closeReason atomic.Uint32 // AuditReason of first explicit closure, not killed flag
}

// kill closes both legs of the flow. Safe to call more than once.
func (f *flow) kill() {
	f.killAs(AuditReasonUnspecified)
}

func (f *flow) killAs(reason AuditReason) {
	f.killed.Store(true)
	f.closeOnce.Do(func() {
		f.closeReason.Store(uint32(reason))
		f.closeFn()
	})
}

// stillAllowed re-checks the flow against a newer snapshot.
func (f *flow) stillAllowed(s *snapshot) bool {
	if s == nil {
		return false
	}
	if f.svc == "" { // DNS: the device must still be an active peer
		d := s.devices[f.src]
		return d != nil && d.id == f.dev
	}
	d := s.authorize(f.src, f.dst, f.port, f.proto)
	return d.ok() && d.dev.id == f.dev && d.svc.id == f.svc && d.grantGeneration == f.grantGeneration &&
		d.svc.dial == f.dial && d.svc.httpCompat == f.httpCompat
}

// flowTable tracks live flows per device. It is touched once when a flow
// starts and once when it ends, never per packet.
type flowTable struct {
	wg     sync.WaitGroup // one per registered flow
	mu     sync.Mutex
	byDev  map[string]map[*flow]struct{}
	closed bool
}

func newFlowTable() *flowTable { return &flowTable{byDev: map[string]map[*flow]struct{}{}} }

type addResult int

const (
	added     addResult = iota
	addClosed           // table closed for shutdown
	addFull             // device already has max live flows
)

// add registers f unless the table is closed or f's device already has
// max live flows (max <= 0: no cap).
func (t *flowTable) add(f *flow, max int) addResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return addClosed
	}
	m := t.byDev[f.dev]
	if max > 0 && len(m) >= max {
		return addFull
	}
	if m == nil {
		m = map[*flow]struct{}{}
		t.byDev[f.dev] = m
	}
	m[f] = struct{}{}
	t.wg.Add(1)
	return added
}

// remove is called once by the flow's own goroutine when it ends (more
// calls are harmless); it unregisters f if killWhere has not already.
func (t *flowTable) remove(f *flow) {
	f.removeOnce.Do(func() {
		t.mu.Lock()
		t.unlink(f)
		t.mu.Unlock()
		t.wg.Done()
	})
}

func (t *flowTable) unlink(f *flow) {
	if m := t.byDev[f.dev]; m != nil {
		delete(m, f)
		if len(m) == 0 {
			delete(t.byDev, f.dev)
		}
	}
}

// wait blocks until the goroutine of every registered flow has called
// remove (use after closeAll, which refuses new flows).
func (t *flowTable) wait() { t.wg.Wait() }

// killWhere unregisters every flow for which pred is true, closes them
// (outside the lock) and returns them.
func (t *flowTable) killWhere(pred func(*flow) bool) []*flow {
	return t.killWhereAs(pred, AuditReasonUnspecified)
}

func (t *flowTable) killWhereAs(pred func(*flow) bool, reason AuditReason) []*flow {
	var victims []*flow
	t.mu.Lock()
	for _, m := range t.byDev {
		for f := range m {
			if pred(f) {
				victims = append(victims, f)
			}
		}
	}
	for _, f := range victims {
		t.unlink(f)
	}
	t.mu.Unlock()
	for _, f := range victims {
		f.killAs(reason)
	}
	return victims
}

// killDevice closes every live flow of one device.
func (t *flowTable) killDevice(dev string) []*flow {
	return t.killWhere(func(f *flow) bool { return f.dev == dev })
}

// closeAll refuses new flows and closes all live ones (shutdown).
func (t *flowTable) closeAll() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	t.killWhereAs(func(*flow) bool { return true }, AuditReasonShutdown)
}

// count returns the number of live flows of dev ("" = all devices).
func (t *flowTable) count(dev string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if dev != "" {
		return len(t.byDev[dev])
	}
	n := 0
	for _, m := range t.byDev {
		n += len(m)
	}
	return n
}

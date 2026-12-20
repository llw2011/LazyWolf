package engine

import (
	"sync"
	"time"
)

// RateWarning is a recent strict connection-limit event. It deliberately
// contains no target address, credentials or authentication result.
type RateWarning struct {
	At          time.Time
	DeviceName  string
	ServiceName string
	Cooldown    time.Duration
}

const maxRateWarnings = 32
const maxWarningSubscribers = 16

// warningLog retains a small, process-local history even after the cooldown
// expires. Snapshot is only called when the console asks for status; neither
// recording nor reading it starts a timer or a background goroutine.
type warningLog struct {
	mu     sync.Mutex
	items  [maxRateWarnings]RateWarning
	next   int
	length int
	subs   map[chan struct{}]struct{}
}

func (w *warningLog) add(item RateWarning) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.items[w.next] = item
	w.next = (w.next + 1) % len(w.items)
	if w.length < len(w.items) {
		w.length++
	}
	for ch := range w.subs {
		select { // One pending notification per subscriber, never block the engine.
		case ch <- struct{}{}:
		default:
		}
	}
}

// subscribe returns nil on capacity exhaustion. Unsubscribe is idempotent;
// channels are not closed so a concurrent publication cannot panic.
func (w *warningLog) subscribe() (<-chan struct{}, func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.subs) >= maxWarningSubscribers {
		return nil, func() {}
	}
	if w.subs == nil {
		w.subs = make(map[chan struct{}]struct{})
	}
	ch := make(chan struct{}, 1)
	w.subs[ch] = struct{}{}
	var once sync.Once
	return ch, func() {
		once.Do(func() { w.mu.Lock(); delete(w.subs, ch); w.mu.Unlock() })
	}
}

// SubscribeRateWarnings is a coalescing signal; callers then obtain a fresh
// RateWarnings snapshot. Neither payload nor subscriber can block the engine.
func (e *Engine) SubscribeRateWarnings() (<-chan struct{}, func()) { return e.warnings.subscribe() }
func (e *Engine) RateWarnings() []RateWarning                      { return e.warnings.snapshot() }

// snapshot returns newest insertion first and never shares mutable storage.
func (w *warningLog) snapshot() []RateWarning {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]RateWarning, 0, w.length)
	for i := 0; i < w.length; i++ {
		out = append(out, w.items[(w.next-1-i+len(w.items))%len(w.items)])
	}
	return out
}

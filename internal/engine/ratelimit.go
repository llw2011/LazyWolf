package engine

import (
	"sync"
	"time"
)

// limiter counts new flows per (device, service) in fixed windows. When a
// pair exceeds max flows in one window it is refused for the cooldown
// (tunnel traffic to 127.0.0.1 is invisible to server-side login protection, so
// LazyWolf watches connection patterns itself). It is consulted once per
// new flow, never per packet, and runs no timers: state advances lazily
// when the next flow arrives.
type limiter struct {
	mu       sync.Mutex
	window   time.Duration
	max      int
	cooldown time.Duration
	now      func() time.Time
	m        map[grantKey]*rlState
}

type rlState struct {
	windowStart  time.Time
	n            int
	blockedUntil time.Time
}

func newLimiter(window time.Duration, max int, cooldown time.Duration) *limiter {
	return &limiter{window: window, max: max, cooldown: cooldown, now: time.Now, m: map[grantKey]*rlState{}}
}

// allow records one new flow for (dev, svc). ok reports whether it may
// proceed; tripped is true exactly once per cooldown, when the pair goes
// over the limit (the caller logs the warning then).
func (l *limiter) allow(dev, svc string) (ok, tripped bool) {
	return l.allowIf(dev, svc, nil)
}

// allowIf validates the current snapshot under the same lock used by pruning.
// This prevents a flow holding an old snapshot from reintroducing an entry
// after the device or service was deleted. A nil predicate skips validation.
func (l *limiter) allowIf(dev, svc string, current func() bool) (ok, tripped bool) {
	if l == nil || l.max <= 0 {
		return true, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if current != nil && !current() {
		return false, false
	}
	now := l.now()
	k := grantKey{dev, svc}
	st := l.m[k]
	if st == nil {
		st = &rlState{windowStart: now}
		l.m[k] = st
	}
	if now.Before(st.blockedUntil) {
		return false, false
	}
	if now.Sub(st.windowStart) >= l.window {
		st.windowStart, st.n = now, 0
	}
	st.n++
	if st.n > l.max {
		st.blockedUntil = now.Add(l.cooldown)
		st.windowStart, st.n = st.blockedUntil, 0
		return false, true
	}
	return true, false
}

// forget drops the state of devices for which keep returns false (called
// on Sync so the map cannot grow without bound).
func (l *limiter) forget(keep func(dev string) bool) {
	l.forgetKeys(func(dev, _ string) bool { return keep(dev) })
}

// forgetKeys removes entries for deleted services as well as removed devices.
func (l *limiter) forgetKeys(keep func(dev, svc string) bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for k := range l.m {
		if !keep(k.dev, k.svc) {
			delete(l.m, k)
		}
	}
}

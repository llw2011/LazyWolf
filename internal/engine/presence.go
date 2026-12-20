package engine

import (
	"sync"
	"time"
)

// presenceWatch wakes subscribers when the observed peer snapshot changes:
// a peer shows a new handshake, a peer disappears, or an endpoint changes
// (the latter through nudge). Device online state itself is decided by the
// console from authenticated device event streams. This watch keeps no age
// window and schedules no timers, so it cannot turn a silent peer offline
// on its own.
type presenceWatch struct {
	mu   sync.Mutex
	last map[string]time.Time // device ID -> last observed handshake
	subs map[chan struct{}]struct{}
}

func (p *presenceWatch) init() {
	p.last = map[string]time.Time{}
	p.subs = map[chan struct{}]struct{}{}
}

func (p *presenceWatch) subscribe() (<-chan struct{}, func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.subs == nil {
		p.subs = map[chan struct{}]struct{}{}
	}
	if len(p.subs) >= maxWarningSubscribers {
		return nil, func() {}
	}
	ch := make(chan struct{}, 1)
	p.subs[ch] = struct{}{}
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			p.mu.Lock()
			delete(p.subs, ch)
			p.mu.Unlock()
		})
	}
}

func (p *presenceWatch) nudge() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.wake()
}

func (p *presenceWatch) wake() {
	for ch := range p.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// observe records the newest handshake per peer and reports whether the
// observed set changed. Any change wakes subscribers so they can read a
// fresh snapshot.
func (p *presenceWatch) observe(peers []PeerStatus) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last == nil {
		p.last = map[string]time.Time{}
		p.subs = map[chan struct{}]struct{}{}
	}
	next := make(map[string]time.Time, len(peers))
	changed := false
	for _, peer := range peers {
		if peer.DeviceID == "" || peer.LastHandshake.IsZero() {
			continue
		}
		next[peer.DeviceID] = peer.LastHandshake
	}
	if len(next) != len(p.last) {
		changed = true
	} else {
		for id, hs := range next {
			if prev, ok := p.last[id]; !ok || !prev.Equal(hs) {
				changed = true
				break
			}
		}
	}
	p.last = next
	if changed {
		p.wake()
	}
	return changed
}

func (p *presenceWatch) clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.last) == 0 {
		return
	}
	p.last = map[string]time.Time{}
	p.wake()
}

// SubscribePresence wakes when the observed peer snapshot may have changed.
// Callers then read Status / console device views. Capacity exhaustion
// returns a nil channel.
func (e *Engine) SubscribePresence() (<-chan struct{}, func()) {
	return e.presence.subscribe()
}

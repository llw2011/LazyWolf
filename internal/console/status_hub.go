package console

import (
	"sync"
	"time"
)

// statusHub coalesces store and presence changes into a monotonic revision
// stream for the console WebSocket. Subscribers receive a wake signal and
// then read a fresh sync snapshot; the engine is never blocked.
const (
	maxStatusSubscribers = 16
	statusEventRing      = 64
)

type statusKind string

const (
	statusKindState    statusKind = "state"
	statusKindPresence statusKind = "presence"
)

type statusEvent struct {
	Revision uint64       `json:"revision"`
	Kinds    []statusKind `json:"kinds"`
	At       time.Time    `json:"at"`
}

type statusSub struct {
	ch      chan struct{}
	pending map[statusKind]struct{}
}

type statusHub struct {
	mu      sync.Mutex
	rev     uint64
	events  [statusEventRing]statusEvent
	next    int
	length  int
	subs    map[<-chan struct{}]*statusSub
	pending map[statusKind]struct{}
}

func newStatusHub() *statusHub {
	return &statusHub{subs: map[<-chan struct{}]*statusSub{}}
}

func (h *statusHub) Revision() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.rev
}

// Notify records kinds under one new revision and wakes subscribers. Rapid
// calls coalesce into a single wake; the next sync still sees the latest
// revision and kind set.
func (h *statusHub) Notify(kinds ...statusKind) uint64 {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending == nil {
		h.pending = map[statusKind]struct{}{}
	}
	for _, k := range kinds {
		if k == "" {
			continue
		}
		h.pending[k] = struct{}{}
	}
	if len(h.pending) == 0 {
		return h.rev
	}
	h.rev++
	out := make([]statusKind, 0, len(h.pending))
	for k := range h.pending {
		out = append(out, k)
	}
	clear(h.pending)
	ev := statusEvent{Revision: h.rev, Kinds: out, At: time.Now().UTC()}
	h.events[h.next] = ev
	h.next = (h.next + 1) % len(h.events)
	if h.length < len(h.events) {
		h.length++
	}
	for _, sub := range h.subs {
		for _, k := range out {
			sub.pending[k] = struct{}{}
		}
		select {
		case sub.ch <- struct{}{}:
		default:
		}
	}
	return h.rev
}

// Take returns and clears the kinds accumulated for one subscriber since its
// last wake, so a coalesced burst never loses presence or state changes.
func (h *statusHub) Take(ch <-chan struct{}) []statusKind {
	h.mu.Lock()
	defer h.mu.Unlock()
	sub := h.subs[ch]
	if sub == nil || len(sub.pending) == 0 {
		return nil
	}
	out := make([]statusKind, 0, len(sub.pending))
	for k := range sub.pending {
		out = append(out, k)
	}
	clear(sub.pending)
	return out
}

func (h *statusHub) Subscribe() (<-chan struct{}, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= maxStatusSubscribers {
		return nil, func() {}
	}
	sub := &statusSub{ch: make(chan struct{}, 1), pending: map[statusKind]struct{}{}}
	h.subs[sub.ch] = sub
	var once sync.Once
	return sub.ch, func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, sub.ch)
			h.mu.Unlock()
		})
	}
}

// CatchUp returns events with revision > since. ok is false when since is
// older than the retained ring (client must take a full sync).
func (h *statusHub) CatchUp(since uint64) (events []statusEvent, rev uint64, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	rev = h.rev
	if since > rev {
		return nil, rev, true
	}
	if since == rev {
		return nil, rev, true
	}
	if h.length == 0 {
		return nil, rev, since == 0
	}
	oldest := h.events[(h.next-h.length+len(h.events))%len(h.events)].Revision
	// A client whose cursor is older than the retained ring must take a
	// full sync; since == oldest-1 still covers the oldest retained event.
	if since != 0 && since < oldest-1 {
		return nil, rev, false
	}
	out := make([]statusEvent, 0, h.length)
	for i := 0; i < h.length; i++ {
		ev := h.events[(h.next-h.length+i+len(h.events))%len(h.events)]
		if ev.Revision > since {
			out = append(out, ev)
		}
	}
	return out, rev, true
}

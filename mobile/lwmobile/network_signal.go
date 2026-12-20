package lwmobile

import "sync"

// networkSignal broadcasts a network-change event to every waiting stream.
// Android calls NetworkChanged from its NetworkCallback; each subscriber has
// its own one-slot channel, so one event wakes all of them instead of only
// the first consumer. A buffered token keeps one notification if a stream
// was not waiting yet. No timer or poll takes part.
type networkSignal struct {
	mu   sync.Mutex
	subs map[chan struct{}]struct{}
}

// subscribe returns a channel plus the release that unregisters it. A stream
// releases its slot when its watch ends, so long-lived sessions do not grow
// the subscriber set on every reconnect.
func (n *networkSignal) subscribe() (<-chan struct{}, func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.subs == nil {
		n.subs = map[chan struct{}]struct{}{}
	}
	ch := make(chan struct{}, 1)
	n.subs[ch] = struct{}{}
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			n.mu.Lock()
			delete(n.subs, ch)
			n.mu.Unlock()
		})
	}
}

func (n *networkSignal) notify() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for ch := range n.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

var appNetwork networkSignal

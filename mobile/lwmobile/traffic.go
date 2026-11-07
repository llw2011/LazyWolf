package lwmobile

import (
	"math"
	"os"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

const trafficNotifyDelay = 500 * time.Millisecond

// sessionTraffic counts successfully transferred inner IP bytes, not encrypted
// WireGuard overhead. One change arms one notification; an idle session has no
// timer. The gate also makes close wait for any notification already in flight.
type sessionTraffic struct {
	mu     sync.Mutex
	rx, tx int64
	closed bool
	timer  *time.Timer
	notify func()
}

func newSessionTraffic(notify func()) *sessionTraffic {
	return &sessionTraffic{notify: notify}
}

func (s *sessionTraffic) add(rx, tx int64) {
	if rx <= 0 && tx <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	nextRx, nextTx := saturatedAdd(s.rx, rx), saturatedAdd(s.tx, tx)
	if nextRx == s.rx && nextTx == s.tx {
		return
	}
	s.rx, s.tx = nextRx, nextTx
	if s.timer == nil {
		s.timer = time.AfterFunc(trafficNotifyDelay, s.flush)
	}
}

func saturatedAdd(total, delta int64) int64 {
	if delta <= 0 {
		return total
	}
	if delta > math.MaxInt64-total {
		return math.MaxInt64
	}
	return total + delta
}

func (s *sessionTraffic) flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timer = nil
	if !s.closed {
		// engine.notify only posts to a bounded channel; it never calls back.
		s.notify()
	}
}

func (s *sessionTraffic) snapshot() (rx, tx int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rx, s.tx
}

func (s *sessionTraffic) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}

// countedTUN preserves the platform TUN's ownership and all other operations.
// Read is upload from Android; Write is download delivered back to Android.
type countedTUN struct {
	tun.Device
	traffic   *sessionTraffic
	gate      sync.Mutex
	closing   bool
	inFlight  sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

func (t *countedTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if !t.begin() {
		return 0, os.ErrClosed
	}
	defer t.inFlight.Done()
	n, err := t.Device.Read(bufs, sizes, offset)
	var total int64
	if offset >= 0 {
		for i := 0; i < n && i < len(bufs) && i < len(sizes); i++ {
			// Count only a reported packet that fits its destination. A backend
			// may return successfully read packets together with a later error.
			if offset <= len(bufs[i]) && sizes[i] > 0 && sizes[i] <= len(bufs[i])-offset {
				total = saturatedAdd(total, int64(sizes[i]))
			}
		}
	}
	t.traffic.add(0, total)
	return n, err
}

func (t *countedTUN) Write(bufs [][]byte, offset int) (int, error) {
	if !t.begin() {
		return 0, os.ErrClosed
	}
	defer t.inFlight.Done()
	n, err := t.Device.Write(bufs, offset)
	var total int64
	if offset >= 0 {
		for i := 0; i < n && i < len(bufs); i++ {
			if offset <= len(bufs[i]) {
				total = saturatedAdd(total, int64(len(bufs[i])-offset))
			}
		}
	}
	t.traffic.add(total, 0)
	return n, err
}

func (t *countedTUN) Close() error {
	t.closeOnce.Do(func() {
		t.gate.Lock()
		t.closing = true
		t.gate.Unlock()
		// Close the platform first to unblock reads/writes. Operations that
		// already entered must account their successful packets before the
		// final snapshot is frozen; no new Add can race the Wait below.
		t.closeErr = t.Device.Close()
		t.inFlight.Wait()
		t.traffic.close()
	})
	return t.closeErr
}

func (t *countedTUN) begin() bool {
	t.gate.Lock()
	defer t.gate.Unlock()
	if t.closing {
		return false
	}
	t.inFlight.Add(1)
	return true
}

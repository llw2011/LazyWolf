// Package authguard bounds unauthenticated work. It never receives credentials
// or forwarded headers. A ticket covers only authentication, not the session.
package authguard

import (
	"net/netip"
	"sync"
	"time"
)

const (
	maxPeers = 2048
	// A relay / local reverse proxy may be the peer of every legitimate
	// client. Keep admitting probes instead of locking out the whole group.
	probeInterval = 250 * time.Millisecond
)

type Config struct {
	MaxPending, MaxPerPeer, Failures int
	Window, Cooldown                 time.Duration
	Now                              func() time.Time
}

// Stats never includes an address, client identifier or request contents.
type Stats struct {
	Failed    uint64
	Throttled uint64
	Busy      uint64
	Pending   int
}

type Outcome uint8

const (
	Abandon Outcome = iota // local cancellation or an unavailable credential store
	Success
	Invalid
)

type bucket struct {
	pending, failures int
	expires, next     time.Time
}

type Guard struct {
	cfg              Config
	mu               sync.Mutex
	stats            Stats
	peers            map[netip.Addr]*bucket
	shared, overflow bucket
	sweep            time.Time
}

func New(c Config) *Guard {
	if c.MaxPending < 1 || c.MaxPerPeer < 1 || c.Failures < 1 || c.Window <= 0 || c.Cooldown <= 0 {
		panic("authguard: invalid configuration")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &Guard{cfg: c, peers: make(map[netip.Addr]*bucket)}
}

func (g *Guard) Snapshot() Stats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stats
}

type Ticket struct {
	guard *Guard
	key   netip.Addr
	b     *bucket
}

func peerIP(remote string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	ip, _ := netip.ParseAddr(remote)
	return ip.Unmap().WithZone("")
}

// Allocate only a bounded number of direct-peer buckets. Rotate expired
// entries on traffic, never on a timer. New addresses share the spill bucket
// when full, without displacing a peer that is already cooling down.
func (g *Guard) selectBucket(key netip.Addr, shared bool, now time.Time) *bucket {
	if !now.Before(g.sweep) {
		for ip, b := range g.peers {
			if b.pending == 0 && !now.Before(b.expires) {
				delete(g.peers, ip)
			}
		}
		g.sweep = now.Add(g.cfg.Window)
	}
	if shared || !key.IsValid() {
		return &g.shared
	}
	if b := g.peers[key]; b != nil {
		return b
	}
	if len(g.peers) >= maxPeers {
		return &g.overflow
	}
	b := new(bucket)
	g.peers[key] = b
	return b
}

// Begin returns nil and the suggested retry delay when no work may start.
// Only the transport peer counts. Multiplexed connections use shared=true.
func (g *Guard) Begin(remote string, shared bool) (*Ticket, time.Duration) {
	key := peerIP(remote)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stats.Pending >= g.cfg.MaxPending {
		g.stats.Busy++
		return nil, time.Second
	}
	now := g.cfg.Now()
	b := g.selectBucket(key, shared, now)
	if !now.Before(b.expires) {
		b.failures = 0
	}
	if b.failures >= g.cfg.Failures {
		if now.Before(b.next) {
			g.stats.Throttled++
			return nil, b.next.Sub(now)
		}
		b.next = now.Add(probeInterval)
	}
	if b != &g.shared && b.pending >= g.cfg.MaxPerPeer {
		g.stats.Busy++
		return nil, time.Second
	}
	b.pending++
	g.stats.Pending++
	return &Ticket{guard: g, key: key, b: b}, 0
}

// Finish is idempotent. Completing a valid request never forgives a different
// in-flight client's failures. Rejections cannot extend a cooldown forever.
func (t *Ticket) Finish(outcome Outcome) {
	g := t.guard
	g.mu.Lock()
	defer g.mu.Unlock()
	b := t.b
	if b == nil {
		return
	}
	t.b = nil
	b.pending--
	g.stats.Pending--
	now := g.cfg.Now()
	if !now.Before(b.expires) {
		b.failures = 0
	}
	if outcome == Invalid {
		g.stats.Failed++
		if b.failures == 0 {
			b.expires = now.Add(g.cfg.Window)
		}
		if b.failures < g.cfg.Failures {
			b.failures++
			if b.failures == g.cfg.Failures {
				b.expires = now.Add(g.cfg.Cooldown)
				b.next = b.expires
				if b == &g.shared || b == &g.overflow {
					b.next = now.Add(min(probeInterval, g.cfg.Cooldown))
				}
			}
		}
	}
	if b.pending == 0 && b.failures == 0 && b != &g.shared && b != &g.overflow {
		delete(g.peers, t.key)
	}
}

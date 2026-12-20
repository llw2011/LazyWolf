package relaypair

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Connector has no local dial destination. Every accepted stream is handed
// exclusively to the home device entry. Only the home opens TCP connections.
type Connector struct {
	target         Target
	id             *Identity
	address        string
	mu             sync.Mutex
	channels, idle int
	generation     uint64
	changes        chan struct{}
	online         chan struct{}
	first          sync.Once
	running        atomic.Bool
}

func (h *Host) Connector(public string) (*Connector, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	id, t, err := loadIdentity(h.dir, identityFile)
	if err != nil {
		return nil, err
	}
	if public == "" {
		public = id.entry
	}
	addr, err := Address(public)
	if err != nil || id.entry != "" && id.entry != addr {
		id.Close()
		return nil, ErrMismatch
	}
	return newConnector(addr, id, t)
}

func newConnector(addr string, id *Identity, t Target) (*Connector, error) {
	if addr == t.Address || !t.valid() || id.Public() == (HostKey{}) {
		id.Close()
		return nil, ErrRejected
	}
	return &Connector{target: t, id: id, address: addr, online: make(chan struct{}), changes: make(chan struct{}, 1)}, nil
}

func (c *Connector) Address() string { return c.address }
func (c *Connector) Ready() bool     { return c.Generation() != 0 }
func (c *Connector) Generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.channels == 0 {
		return 0
	}
	return c.generation
}
func (c *Connector) Available() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.idle > 0
}
func (c *Connector) Changes() <-chan struct{} { return c.changes }
func (c *Connector) update(total, spare int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.idle += spare
	if total > 0 && c.channels == 0 {
		c.generation++
		select {
		case c.changes <- struct{}{}:
		default:
		}
	}
	c.channels += total
}
func (c *Connector) FirstOnline() <-chan struct{} { return c.online }
func (c *Connector) Close()                       { c.id.Close() }

// Run keeps spare channels for concurrent HTTPS, long-lived catalog and
// WireGuard streams. Replacement starts on dispatch or I/O failure, never
// on a polling schedule. The caller owns the context and closes the key.
func (c *Connector) Run(ctx context.Context, serve func(context.Context, net.Conn)) error {
	if serve == nil || !c.running.CompareAndSwap(false, true) {
		return ErrRejected
	}
	defer c.running.Store(false)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			backoff := 250 * time.Millisecond
			for ctx.Err() == nil {
				conn, err := c.target.connect(ctx, c.id, attach, entryBinding(c.address))
				if err == nil {
					c.update(1, 1)
					c.first.Do(func() { close(c.online) })
					if dispatched(ctx, conn) {
						c.update(0, -1)
						wg.Go(func() {
							defer c.update(-1, 0)
							defer conn.NetConn().Close()
							stop := context.AfterFunc(ctx, func() { conn.NetConn().Close() })
							defer stop()
							serve(ctx, conn)
						})
						backoff = 250 * time.Millisecond
						continue
					}
					c.update(-1, -1)
					conn.NetConn().Close()
				}
				// A rejected, rotated or untrusted target may later be replaced by
				// the administrator. Never retry it as unpinned or via another origin.
				if errors.Is(err, ErrIdentity) || errors.Is(err, ErrRejected) {
					backoff = 15 * time.Second
				}
				wait := time.NewTimer(backoff + time.Duration(rand.Int64N(int64(backoff/2))))
				select {
				case <-ctx.Done():
					wait.Stop()
					return
				case <-wait.C:
				}
				backoff = min(backoff*2, 15*time.Second)
			}
		})
	}
	wg.Wait()
	return nil
}

func dispatched(ctx context.Context, conn *tls.Conn) bool {
	stop := context.AfterFunc(ctx, func() { conn.NetConn().Close() })
	defer stop()
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != take {
		return false
	}
	if conn.SetWriteDeadline(time.Now().Add(timeout)) != nil {
		return false
	}
	_, err := conn.Write([]byte{taken})
	return err == nil && conn.SetWriteDeadline(time.Time{}) == nil
}

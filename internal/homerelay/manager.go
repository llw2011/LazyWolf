// Package homerelay connects a Windows home service to an optional independent
// relay. Pairing and startup share the service account and its protected key.
package homerelay

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"lazywolf/internal/authguard"
	"lazywolf/internal/console"
	"lazywolf/internal/homeentry"
	"lazywolf/internal/paths"
	"lazywolf/internal/relaypair"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

type Manager struct {
	st      *store.Store
	dir     string
	cert    tls.Certificate
	port    uint16
	ops     sync.Mutex // serialize local operator actions, never held by store callbacks
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	pairing context.CancelFunc
	handler http.Handler
	active  *link
	closed  bool
	wg      sync.WaitGroup
}

type link struct {
	entry     *homeentry.Entry
	cancel    context.CancelFunc
	connector *relaypair.Connector
	hash      [32]byte
	verified  atomic.Uint64
	marker    string
	tested    chan struct{}
	done      chan struct{}
}

func New(st *store.Store, cert tls.Certificate, port uint16) *Manager {
	return &Manager{st: st, cert: cert, port: port, dir: filepath.Join(st.Dir(), "relay-home")}
}

// Attach must run before accepting requests. Only an explicitly paired home in
// enhanced mode opens connections. Existing installations need no migration.
func (m *Manager) Attach(ctx context.Context, devices http.Handler) error {
	m.mu.Lock()
	if m.closed || m.ctx != nil || devices == nil {
		m.mu.Unlock()
		return relaypair.ErrRejected
	}
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.handler = devices
	m.mu.Unlock()
	m.st.OnChange(func() { _ = m.refresh(false) })
	return m.refresh(false)
}

func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	if m.cancel != nil {
		m.cancel()
	}
	m.stopLocked()
	m.mu.Unlock()
	m.ops.Lock()
	m.ops.Unlock()
	m.wg.Wait()
}

func (m *Manager) allowed() bool {
	return !m.st.StateUncertain() && store.NormConnectPath(m.st.Settings().ConnectPath) == store.ConnectPathEnhanced && m.st.HasRelaySecret()
}

func (m *Manager) stopLocked() {
	if m.active != nil {
		m.active.cancel()
		m.active = nil
	}
}

func (m *Manager) refresh(replace bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil || !m.allowed() {
		if m.pairing != nil {
			m.pairing()
		}
		m.stopLocked()
		return nil
	}
	secret, err := m.st.RelaySecret()
	if err != nil {
		m.stopLocked()
		return err
	}
	defer clear(secret)
	hash := sha256.Sum256(secret)
	if m.active != nil && m.active.hash == hash && !replace {
		return nil
	}
	m.stopLocked()
	if _, err := os.Lstat(m.dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	h, err := relaypair.OpenHost(m.dir)
	if err != nil {
		return err
	}
	c, err := h.Connector("")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	marker := rand.Text()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead && r.Host == c.Address() && r.RequestURI == verifyPath {
			w.Header().Set("X-LazyWolf-Entry", marker)
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		m.handler.ServeHTTP(w, r)
	})
	entry, err := homeentry.New(m.cert, handler, secret, m.port)
	if err != nil {
		c.Close()
		return err
	}
	ctx, cancel := context.WithCancel(m.ctx)
	l := &link{entry: entry, marker: marker, cancel: cancel, connector: c, hash: hash, tested: make(chan struct{}), done: make(chan struct{})}
	m.active = l
	m.wg.Go(func() {
		defer close(l.done)
		defer c.Close()
		defer entry.Close()
		_ = c.Run(ctx, entry.ServeConn)
	})
	m.wg.Go(func() {
		var once sync.Once
		signal := func() { once.Do(func() { close(l.tested) }) }
		defer signal()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.Changes():
				if gen := c.Generation(); gen != 0 && gen != l.verified.Load() {
					if probe(ctx, c.Address(), m.cert, l.marker) {
						l.verified.Store(gen)
					}
					signal()
				}
			}
		}
	})
	return nil
}

const verifyPath = "/.well-known/lazywolf-device-entry"

// AuthenticationStats follows the current pairing, including reconnects.
func (m *Manager) AuthenticationStats() authguard.Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil || m.active.entry == nil {
		return authguard.Stats{}
	}
	return m.active.entry.AuthenticationStats()
}

func (l *link) online() bool {
	gen := l.connector.Generation()
	return gen != 0 && gen == l.verified.Load() && l.connector.Available()
}

// Dial the public side through a new socket and require the original home's
// TLS key. Merely getting a control-channel acknowledgement proves too little.
func probe(parent context.Context, address string, cert tls.Certificate, marker string) bool {
	pin, err := tlspin.FromDER(cert.Certificate[0])
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	transport, err := tlspin.HTTPTransport(pin, tlspin.HTTPOptions{})
	if err != nil {
		return false
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+address+verifyPath, nil)
	if err != nil {
		return false
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode == http.StatusNoContent && res.Header.Get("X-LazyWolf-Entry") == marker
}

func (m *Manager) current() *link {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// WaitOnline returns only after a pinned round trip through the public
// entry. It never treats a stale pairing or a replaced link as verified.
func (m *Manager) WaitOnline(ctx context.Context) error {
	l := m.current()
	if l == nil {
		return relaypair.ErrUnavailable
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-l.done:
		return relaypair.ErrUnavailable
	case <-l.tested:
		if l == m.current() && l.online() {
			return nil
		}
		return relaypair.ErrUnavailable
	}
}

func (m *Manager) Source() *console.ExternalEntry {
	l := m.current()
	if l == nil {
		return nil
	}
	return &console.ExternalEntry{Address: l.connector.Address(), Ready: func() bool {
		return l.online() && l == m.current()
	}}
}

func (m *Manager) status() console.RelayStatus {
	var status console.RelayStatus
	if e := m.Source(); e != nil {
		status.Address = e.Address
		status.Online = e.Ready()
	}
	if h, err := relaypair.OpenHost(m.dir); err == nil {
		status.Pending = h.Pending()
	}
	return status
}

func (m *Manager) Admin(ctx context.Context, req console.RelayRequest) (console.RelayStatus, error) {
	if req.Action == "status" {
		if l := m.current(); l != nil && !l.online() && l.connector.Available() {
			select {
			case <-l.tested:
				gen := l.connector.Generation()
				if probe(ctx, l.connector.Address(), m.cert, l.marker) {
					l.verified.Store(gen)
				}
			default:
			}
		}
		return m.status(), nil
	}
	if !m.ops.TryLock() {
		return console.RelayStatus{}, relaypair.ErrPending
	}
	defer m.ops.Unlock()
	m.mu.Lock()
	if m.closed || m.ctx == nil || m.ctx.Err() != nil {
		m.mu.Unlock()
		return console.RelayStatus{}, relaypair.ErrRejected
	}
	action, cancelAction := context.WithCancel(m.ctx)
	m.pairing = cancelAction
	m.mu.Unlock()
	end := context.AfterFunc(ctx, cancelAction)
	defer func() { end(); cancelAction(); m.mu.Lock(); m.pairing = nil; m.mu.Unlock() }()
	ctx = action
	if !m.allowed() {
		return console.RelayStatus{}, relaypair.ErrRejected
	}
	if req.Action == "pair" {
		if _, err := relaypair.Parse(req.Code, ""); err != nil {
			return console.RelayStatus{}, err
		}
		if err := os.Mkdir(m.dir, 0700); err == nil {
			if err := paths.Restrict(m.dir); err != nil {
				return console.RelayStatus{}, err
			}
		} else if !errors.Is(err, os.ErrExist) {
			return console.RelayStatus{}, err
		}
	}
	h, err := relaypair.OpenHost(m.dir)
	if err != nil {
		return console.RelayStatus{}, err
	}
	old := m.current()
	switch req.Action {
	case "pair":
		op, cancel := context.WithTimeout(ctx, 19*time.Second)
		defer cancel()
		err = h.ConnectEntry(op, req.Code, req.Address)
		if errors.Is(err, relaypair.ErrUnconfirmed) || errors.Is(err, relaypair.ErrPending) {
			err = h.RecoverEntry(op, req.Code, req.Address)
		}
		if err != nil {
			return console.RelayStatus{}, err
		}
	case "discard":
		if err := h.CancelPending(); err != nil {
			return console.RelayStatus{}, err
		}
		return m.status(), nil
	case "disconnect":
		if err := h.Forget(); err != nil {
			return console.RelayStatus{}, err
		}
	default:
		return console.RelayStatus{}, relaypair.ErrRejected
	}
	// A successful atomic replacement must be reflected in the running
	// service even if the browser disconnected immediately after the write.
	if err := m.refresh(true); err != nil {
		return console.RelayStatus{}, err
	}
	if old != nil {
		select {
		case <-old.done:
		case <-ctx.Done():
			return console.RelayStatus{}, ctx.Err()
		}
	}
	if l := m.current(); l != nil {
		select {
		case <-l.tested:
		case <-ctx.Done():
		case <-time.After(7 * time.Second):
		}
	}
	if ctx.Err() != nil || req.Action == "pair" && m.current() == nil {
		return console.RelayStatus{}, relaypair.ErrUnavailable
	}
	return m.status(), nil
}

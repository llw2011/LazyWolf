package console

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/homebrowser"
	"lazywolf/internal/homebrowser/browserhost"
	"lazywolf/internal/store"
)

const (
	windowCleanupWait  = 1500 * time.Millisecond
	windowPingInterval = 8 * time.Second
	windowPongWait     = 10 * time.Second
)

// Count a slot until the old profile has actually been cleaned up. After
// transport shutdown only, one authorized replacement for the same device
// may wait for that slot. An active window is never preempted.
type windowPool struct {
	mu     sync.Mutex
	active map[string]*windowSlot
}

type windowSlot struct {
	pool  *windowPool
	id    string
	ready chan struct{} // nil for an immediately available slot

	// Protected by pool.mu.
	draining bool
	next     *windowSlot
}

func (p *windowPool) reserve(id string) *windowSlot {
	p.mu.Lock()
	defer p.mu.Unlock()
	if old := p.active[id]; old != nil {
		if !old.draining || old.next != nil {
			return nil
		}
		old.next = &windowSlot{pool: p, id: id, ready: make(chan struct{})}
		return old.next
	}
	if len(p.active) >= 3 {
		return nil
	}
	if p.active == nil {
		p.active = make(map[string]*windowSlot)
	}
	slot := &windowSlot{pool: p, id: id}
	p.active[id] = slot
	return slot
}

func (slot *windowSlot) await(ctx context.Context, closing, revoked <-chan struct{}) bool {
	if slot.ready == nil {
		return true
	}
	timer := time.NewTimer(windowCleanupWait)
	defer timer.Stop()
	select {
	case <-slot.ready:
		return true
	case <-ctx.Done():
	case <-closing:
	case <-revoked:
	case <-timer.C:
	}
	return false
}

func (slot *windowSlot) release() {
	p := slot.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	current := p.active[slot.id]
	switch {
	case current == slot:
		if slot.next == nil {
			delete(p.active, slot.id)
			return
		}
		p.active[slot.id] = slot.next
		close(slot.next.ready)
	case current != nil && current.next == slot:
		// The waiter timed out or lost authorization before the handoff.
		current.next = nil
	}
}

func windowBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	writeErr(w, http.StatusConflict, "busy", "window in use")
}

func parseWindowViewport(raw string) homebrowser.Viewport {
	w, h, _ := strings.Cut(raw, "x")
	width, _ := strconv.Atoi(w)
	height, _ := strconv.Atoi(h)
	v := homebrowser.Viewport{Width: width, Height: height}
	if raw != strconv.Itoa(width)+"x"+strconv.Itoa(height) || !v.Valid() {
		return homebrowser.Viewport{}
	}
	return v
}

func (s *Server) serveDeviceWindow(w http.ResponseWriter, r *http.Request, escaped bool) {
	s.openDeviceWindow(w, r, escaped, browserhost.Open, browserhost.Available)
}

func (s *Server) openDeviceWindow(w http.ResponseWriter, r *http.Request, escaped bool, open homebrowser.OpenSurface, available func() bool) {
	if r.TLS == nil || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 ||
		len(r.Header.Values("Sec-Fetch-Site")) != 0 {
		writeErr(w, http.StatusForbidden, "device_only", "requires a secure device connection")
		return
	}
	v := parseWindowViewport(r.Header.Get(devicecatalog.WindowViewport))
	if r.Method != http.MethodGet || escaped || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !v.Valid() ||
		len(r.Header.Values(devicecatalog.WindowViewport)) != 1 || len(r.Header.Values(devicecatalog.WindowService)) != 1 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "invalid window request")
		return
	}
	// This helper only parses the bearer and enforces the shared attempt
	// budget. OpenBrowserSiteGrant checks a separate device-and-service key.
	id, token, ok := s.authorizeDeviceCatalog(w, r)
	if !ok {
		return
	}
	// The first static viewer did not send a capabilities header on open.
	level := max(devicecatalog.StaticWindows, devicecatalog.BrowserCapability(r.Header))
	grant, err := s.st.OpenBrowserSiteGrant(id, r.Header.Get(devicecatalog.WindowService), token, level)
	clear(token[:])
	revoked := grant.Revoked
	if err != nil || revoked == nil {
		s.catalogLim.fail(clientIP(r), s.cfg.Now())
		writeErr(w, http.StatusUnauthorized, "window_denied", "window authorization failed")
		return
	}
	key, err := base64.StdEncoding.Strict().DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	if err != nil || len(key) != 16 || len(r.Header.Values("Sec-WebSocket-Key")) != 1 ||
		len(r.Header.Values("Sec-WebSocket-Extensions")) != 0 || len(r.Header.Values("Sec-WebSocket-Protocol")) != 0 {
		writeErr(w, http.StatusUpgradeRequired, "upgrade_required", "expected a device window stream")
		return
	}
	var policyFor func(string) (homebrowser.Policy, error)
	switch grant.Kind {
	case store.KindDashboard:
		policyFor = homebrowser.NewDashboardPolicy
	case store.KindDynamicBrowser:
		policyFor = homebrowser.NewDynamicPolicy
	case store.KindBrowser:
		policyFor = homebrowser.NewPolicy
	default:
		writeErr(w, http.StatusForbidden, "window_denied", "window authorization failed")
		return
	}
	policy, err := policyFor(grant.Start)
	if err == nil {
		policy, err = policy.WithCertificateSHA256(grant.CertificateSHA256, grant.AllowExpired)
	}
	if err != nil || !available() {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "window unavailable")
		return
	}
	slot := s.windows.reserve(id)
	if slot == nil {
		windowBusy(w)
		return
	}
	defer slot.release()
	ready := slot.await(r.Context(), s.closing, revoked)
	// A release can race revocation. Check the original lease even when
	// the waiter woke up on the handoff channel.
	select {
	case <-r.Context().Done():
		return
	case <-s.closing:
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "window unavailable")
		return
	case <-revoked:
		writeErr(w, http.StatusUnauthorized, "window_denied", "window authorization failed")
		return
	default:
	}
	if !ready {
		windowBusy(w)
		return
	}
	ws, err := acceptWebSocket(w, r)
	if err != nil {
		if err == errWSNotUpgrade {
			writeErr(w, http.StatusUpgradeRequired, "upgrade_required", "expected a device window stream")
		}
		return
	}
	defer ws.Close()
	s.streamOpened(id)
	defer s.streamClosed(id)
	wire := windowWire{Conn: ws.c, revoked: revoked, slot: slot}
	stream := &windowConn{Conn: wire, socket: devicecatalog.HostWindowSocket(wire)}
	ctx, cancel := context.WithCancel(r.Context())
	var watchers sync.WaitGroup
	// Shutdown must also cancel ServeWindow while a Ping is blocked behind
	// a frame write. ServeWindow closes the wire to interrupt pending I/O.
	watchers.Go(func() {
		defer cancel()
		select {
		case <-ctx.Done():
		case <-s.closing:
		case <-revoked:
		}
	})
	watchers.Go(func() {
		defer cancel()
		heartbeat := time.NewTimer(windowPingInterval)
		defer heartbeat.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-heartbeat.C:
				if stream.socket.PingAndWait(ctx, windowPongWait) != nil {
					return
				}
				heartbeat.Reset(windowPingInterval)
			}
		}
	})
	defer func() {
		cancel()
		stream.Close()
		watchers.Wait()
	}()
	// No page, gesture or renderer errors are reflected to a device or log.
	_ = homebrowser.ServeWindow(ctx, revoked, 15*time.Minute, stream, policy, v, open)
}

// Test the original lease at each actual transport write. The WebSocket
// header may have blocked, or an image may have waited behind a heartbeat.
// A renewed grant must never release such a queued image.
type windowWire struct {
	net.Conn
	revoked <-chan struct{}
	slot    *windowSlot
}

func (c windowWire) Write(b []byte) (int, error) {
	select {
	case <-c.revoked:
		return 0, homebrowser.ErrRevoked
	default:
		return c.Conn.Write(b)
	}
}

func (c windowWire) Close() error {
	// Both ServeWindow and the WebSocket write deadline can close the
	// transport. Mark the slot before EOF can trigger an immediate reopen.
	if c.slot != nil {
		c.slot.pool.mu.Lock()
		c.slot.draining = true
		c.slot.pool.mu.Unlock()
	}
	return c.Conn.Close()
}

// ServeWindow uses a length-prefixed stream. The WebSocket already provides
// message boundaries, so lengths are consumed and reconstructed here. No
// untrusted payload length is used for allocation before its direction cap.
type windowConn struct {
	net.Conn
	socket *devicecatalog.WindowSocket
	input  []byte
	size   uint32
}

func (c *windowConn) Read(dst []byte) (int, error) {
	if len(c.input) == 0 {
		b, err := c.socket.ReadMessage()
		if err != nil {
			return 0, err
		}
		c.input = make([]byte, 4+len(b))
		binary.BigEndian.PutUint32(c.input, uint32(len(b)))
		copy(c.input[4:], b)
	}
	n := copy(dst, c.input)
	c.input = c.input[n:]
	return n, nil
}

func (c *windowConn) Write(b []byte) (int, error) {
	if c.size == 0 {
		if len(b) != 4 {
			return 0, homebrowser.ErrFrame
		}
		if c.size = binary.BigEndian.Uint32(b); c.size == 0 || c.size > devicecatalog.WindowImageMax {
			return 0, homebrowser.ErrFrame
		}
	} else {
		if len(b) != int(c.size) {
			return 0, homebrowser.ErrFrame
		}
		if err := c.socket.WriteMessage(b); err != nil {
			return 0, err
		}
		c.size = 0
	}
	return len(b), nil
}

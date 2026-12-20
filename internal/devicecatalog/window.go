package devicecatalog

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

const (
	WindowPath     = "/api/device/window"
	WindowService  = "X-LazyWolf-Window-Service"
	WindowViewport = "X-LazyWolf-Window-Viewport"
	WindowInputMax = 4096
	WindowImageMax = 10 << 20
)

// The original browser capability stays unchanged so updated phones can
// still use static windows on earlier servers.
const DynamicHeader = "X-LazyWolf-Dynamic"
const DashboardHeader = "X-LazyWolf-Dashboard"
const WindowUpdate byte = 0 // A normal action reply always starts with the PNG signature.

type BrowserLevel uint8

const (
	NoWindows BrowserLevel = iota
	StaticWindows
	DynamicWindows
	DashboardWindows
)

func declareWindows(h http.Header) {
	h.Set(BrowserHeader, "1")
	h.Set(DynamicHeader, "1")
	h.Set(DashboardHeader, "1")
}

func BrowserCapability(h http.Header) BrowserLevel {
	if h.Get(BrowserHeader) != "1" {
		return NoWindows
	}
	if h.Get(DynamicHeader) == "1" {
		if h.Get(DashboardHeader) == "1" {
			return DashboardWindows
		}
		return DynamicWindows
	}
	return StaticWindows
}

// DeriveWindowToken is scoped to one device and one explicitly shared window.
// It cannot read the catalog, change purpose, or open a different service.
func DeriveWindowToken(psk keys.PresharedKey, server keys.PublicKey, id, service string) ([32]byte, error) {
	defer psk.Zero()
	if !validID(service, "svc_") {
		return [32]byte{}, ErrAuth
	}
	return deriveBearer(psk, server, id, "lazywolf/device-window/v1\x00"+service+"\x00")
}

var ErrWindowBusy = errors.New("device window: in use")

// Only a short-lived failure before the upgrade is eligible. Preserve the
// normal error for callers and never override a server's Retry-After.
type temporaryWindowError struct{ error }

func (e temporaryWindowError) Unwrap() error { return e.error }

func retryWindowDial(err error) bool {
	var temporary temporaryWindowError
	var network net.Error
	return errors.As(err, &temporary) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		(errors.As(err, &network) && network.Timeout())
}

// DialWindow uses a fresh nonce and a fresh pinned connection to the same
// saved HTTPS mount on each attempt. Never reopen an upgraded stream or
// replay input. The caller's single deadline covers the entire exchange.
func DialWindow(ctx context.Context, origin, prefix, id, service, viewport string, pin tlspin.Pin, token [32]byte) (*WindowSocket, error) {
	defer clear(token[:])
	delays := [...]time.Duration{350 * time.Millisecond, time.Second}
	for i := 0; ; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt, cancel := context.WithTimeout(ctx, Timeout)
		ws, err := dialWindowOnce(attempt, origin, prefix, id, service, viewport, pin, token)
		cancel()
		if err == nil || i == len(delays) || !retryWindowDial(err) {
			return ws, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delays[i]):
		}
	}
}

func dialWindowOnce(ctx context.Context, origin, prefix, id, service, viewport string, pin tlspin.Pin, token [32]byte) (*WindowSocket, error) {
	defer clear(token[:])
	prefix, err := CanonicalAPIPrefix(prefix)
	if err != nil || ValidateOrigin(origin) != nil || pin.IsZero() || token == [32]byte{} ||
		!ValidDeviceID(id) || !validID(service, "svc_") {
		return nil, ErrUnsupported
	}
	tr, err := tlspin.HTTPTransport(pin, tlspin.HTTPOptions{KeepAlive: true, Timeout: Timeout, MaxHeaderBytes: 16 << 10})
	if err != nil {
		return nil, err
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+prefix+WindowPath, nil)
	if err != nil {
		return nil, ErrUnsupported
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, ErrUnavailable
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
	req.Header.Set(DeviceHeader, id)
	declareWindows(req.Header)
	req.Header.Set(WindowService, service)
	req.Header.Set(WindowViewport, viewport)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, ErrAuth
		case http.StatusTooManyRequests:
			return nil, ErrThrottled
		case http.StatusConflict, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			cause := ErrUnavailable
			if resp.StatusCode == http.StatusConflict {
				cause = ErrWindowBusy
			}
			if len(resp.Header.Values("Retry-After")) == 0 {
				return nil, temporaryWindowError{cause}
			}
			return nil, cause
		default:
			return nil, ErrUnavailable
		}
	}
	conn, ok := resp.Body.(io.ReadWriteCloser)
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if !ok || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		len(resp.Header.Values("Sec-WebSocket-Accept")) != 1 ||
		resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) ||
		resp.Header.Get("Sec-WebSocket-Extensions") != "" || resp.Header.Get("Sec-WebSocket-Protocol") != "" {
		resp.Body.Close()
		return nil, ErrReply
	}
	return &WindowSocket{conn: conn, client: true}, nil
}

// WindowSocket carries exactly one unfragmented binary message per PNG or
// gesture. Unlike the catalog stream it never accepts text or JSON envelopes.
// There is a single reader; control frames share the serialized writer.
type WindowSocket struct {
	conn   io.ReadWriteCloser
	client bool
	mu     sync.Mutex
	probe  atomic.Pointer[windowProbe]
}

type windowProbe struct {
	challenge [8]byte
	received  chan time.Time
}

func HostWindowSocket(conn io.ReadWriteCloser) *WindowSocket { return &WindowSocket{conn: conn} }
func (s *WindowSocket) Close() error                         { return s.conn.Close() }
func (s *WindowSocket) Ping() error                          { return s.write(9, nil) }

// PingAndWait is host-only. The existing ReadMessage loop handles the Pong,
// including a reply that arrives before the Ping write has returned. Only
// that probe's echo counts; unrelated traffic cannot extend the deadline.
func (s *WindowSocket) PingAndWait(ctx context.Context, wait time.Duration) error {
	if s.client || wait <= 0 {
		return ErrReply
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p := &windowProbe{received: make(chan time.Time, 1)}
	if _, err := rand.Read(p.challenge[:]); err != nil {
		return err
	}
	if !s.probe.CompareAndSwap(nil, p) {
		return ErrReply
	}
	defer s.probe.Store(nil)
	if err := s.write(9, p.challenge[:]); err != nil {
		return err
	}
	// Large frames share the writer. Only charge the peer for time after
	// its Ping was actually sent, not time spent waiting for that writer.
	deadline := time.Now().Add(wait)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var at time.Time
	select {
	case <-ctx.Done():
		return ctx.Err()
	case at = <-p.received:
	case <-timer.C:
		// If both channels became ready while we were descheduled, use
		// the reader's timestamp, not the order selected by the scheduler.
		select {
		case at = <-p.received:
		default:
			return context.DeadlineExceeded
		}
	}
	if !at.Before(deadline) {
		return context.DeadlineExceeded
	}
	return ctx.Err()
}

func (s *WindowSocket) WriteMessage(b []byte) error {
	if len(b) == 0 || len(b) > WindowImageMax || s.client && len(b) > WindowInputMax {
		return ErrReply
	}
	return s.write(2, b)
}

func (s *WindowSocket) write(op byte, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	deadline := time.AfterFunc(12*time.Second, func() { s.Close() })
	defer deadline.Stop()
	var buf [14]byte
	h := append(buf[:0], 0x80|op)
	switch {
	case len(payload) < 126:
		h = append(h, byte(len(payload)))
	case len(payload) <= 65535:
		h = binary.BigEndian.AppendUint16(append(h, 126), uint16(len(payload)))
	default:
		h = binary.BigEndian.AppendUint64(append(h, 127), uint64(len(payload)))
	}
	if s.client {
		h[1] |= 0x80
		// Client gestures are small. Mask into a single WebSocket frame so
		// the TLS transport need not send a separate record for the header.
		// Keep host images split: the grant is checked on each actual write.
		frame := make([]byte, len(h)+4+len(payload))
		defer clear(frame)
		copy(frame, h)
		mask := frame[len(h) : len(h)+4]
		if _, err := rand.Read(mask); err != nil {
			return err
		}
		masked := frame[len(h)+4:]
		for i, b := range payload {
			masked[i] = b ^ mask[i%4]
		}
		h, payload = frame, nil
	}
	for _, data := range [][]byte{h, payload} {
		if len(data) == 0 {
			continue
		}
		if n, err := s.conn.Write(data); err != nil {
			return err
		} else if n != len(data) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *WindowSocket) ReadMessage() ([]byte, error) {
	for {
		deadline := time.AfterFunc(52*time.Second, func() { s.Close() })
		op, data, err := s.read()
		deadline.Stop()
		if err != nil {
			return nil, err
		}
		switch op {
		case 2:
			return data, nil
		case 8:
			return nil, io.EOF
		case 9:
			if err := s.write(10, data); err != nil {
				return nil, err
			}
		case 10:
			if p := s.probe.Load(); p != nil && len(data) == len(p.challenge) && [8]byte(data) == p.challenge {
				select {
				case p.received <- time.Now():
				default: // duplicate
				}
			}
		}
	}
}

func (s *WindowSocket) read() (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(s.conn, h[:]); err != nil {
		return 0, nil, err
	}
	op := h[0] & 15
	if h[0]&0xf0 != 0x80 || (h[1]&0x80 != 0) == s.client ||
		(op != 2 && op != 8 && op != 9 && op != 10) {
		return 0, nil, ErrReply
	}
	n := uint64(h[1] & 127)
	if op >= 8 && n > 125 {
		return 0, nil, ErrReply
	}
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(s.conn, b[:]); err != nil {
			return 0, nil, err
		}
		if n = uint64(binary.BigEndian.Uint16(b[:])); n < 126 {
			return 0, nil, ErrReply
		}
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(s.conn, b[:]); err != nil {
			return 0, nil, err
		}
		if n = binary.BigEndian.Uint64(b[:]); n <= 65535 {
			return 0, nil, ErrReply
		}
	}
	if op == 2 && n == 0 || n > WindowImageMax || !s.client && n > WindowInputMax {
		return 0, nil, ErrReply
	}
	var mask [4]byte
	if !s.client {
		if _, err := io.ReadFull(s.conn, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	data := make([]byte, int(n))
	if _, err := io.ReadFull(s.conn, data); err != nil {
		return 0, nil, err
	}
	if !s.client {
		for i := range data {
			data[i] ^= mask[i%4]
		}
	}
	return op, data, nil
}

package devicecatalog

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"lazywolf/internal/tlspin"
)

// PeerStream is a pinned, read-only subscription to the device catalog.
// The caller supplies a session-owned catalog bearer, never the device PSK.
type PeerStream struct {
	Origin, APIPrefix, DeviceID string
	Pin                         tlspin.Pin
	DialContext                 func(context.Context, string, string) (net.Conn, error)
	Logf                        func(string, ...any)
	// OnCatalog receives the complete validated snapshot. A zero reply
	// withdraws all actions on authentication failure.
	OnCatalog func(Reply)
	// OnDeviceUnauthorized is terminal and runs after pending actions are
	// withdrawn. A proxy refusal alone must never stop a device's tunnel.
	OnDeviceUnauthorized func()
	// Provider permissions last only for the lifetime of this stream.
	// An opted-in provider always requests a fresh snapshot after reconnect.
	OnDisconnect  func(error)
	AppPolicy     bool
	ServiceChecks bool
	Browsers      bool
	// Retry is closed or signalled by the caller when a new network event
	// makes another attempt worthwhile. A connected stream retries at once
	// after its socket closes; a failed attempt waits for this event instead
	// of a backoff timer. Nil means a failed attempt ends the watch.
	Retry <-chan struct{}
}

// Watch delivers complete, validated snapshots in order until cancellation.
// A revoked credential clears existing peers. A temporary network failure
// resumes at the last applied revision unless OnDisconnect withdraws
// the policy and requires a fresh snapshot.
func (s PeerStream) Watch(ctx context.Context, token [32]byte, apply func([]Peer)) {
	defer clear(token[:])
	if apply == nil {
		if s.OnCatalog == nil {
			return
		}
		apply = func([]Peer) {}
	}
	var since uint64
	for ctx.Err() == nil {
		connected, err := s.watchOnce(ctx, &token, &since, apply)
		if s.OnDisconnect != nil {
			s.OnDisconnect(err)
			since = 0
		}
		if ctx.Err() != nil {
			return
		}
		switch {
		case errors.Is(err, ErrAuth):
			if s.OnCatalog != nil {
				s.OnCatalog(Reply{})
			}
			apply(nil)
			if errors.Is(err, ErrDeviceUnauthorized) && s.OnDeviceUnauthorized != nil && ctx.Err() == nil {
				s.OnDeviceUnauthorized()
			}
			return
		case errors.Is(err, ErrUnsupported), errors.Is(err, tlspin.ErrMismatch):
			// Legacy consoles may support the initial request but not streams.
			return
		case errors.Is(err, ErrReply):
			// A malformed frame would fail identically on an immediate retry;
			// stop instead of spinning on the same broken peer.
			return
		}
		if connected {
			// A connected stream closed by the peer or the network is an
			// event: reconnect immediately, without a backoff timer.
			if s.Logf != nil {
				s.Logf("lazywolf: catalog stream interrupted; reconnecting")
			}
			continue
		}
		// The attempt itself failed. Wait for the caller's network event
		// rather than a timer; no event source means the watch ends here.
		if s.Retry == nil {
			return
		}
		if s.Logf != nil {
			s.Logf("lazywolf: catalog stream unavailable; waiting for a network event")
		}
		select {
		case <-ctx.Done():
			return
		case <-s.Retry:
		}
	}
}

func (s PeerStream) watchOnce(ctx context.Context, token *[32]byte, since *uint64, apply func([]Peer)) (bool, error) {
	ws, err := s.upgrade(ctx, *since, token)
	if err != nil {
		return false, err
	}
	defer ws.Close()
	stop := context.AfterFunc(ctx, func() { _ = ws.Close() })
	defer stop()
	// The server sends a ping every 25s and enforces a 10s pong deadline.
	// One reader handles both pongs and updates; a burst cannot drop its
	// last snapshot or overtake a previous one on a separate goroutine.
	connected := false
	for ctx.Err() == nil {
		payload, err := readStreamMessage(ws, MaxReplySize+1024)
		if err != nil {
			return connected, err
		}
		var msg struct {
			Type     string `json:"type"`
			Revision uint64 `json:"revision"`
			Catalog  Reply  `json:"catalog"`
		}
		if json.Unmarshal(payload, &msg) != nil {
			return connected, ErrReply
		}
		switch msg.Type {
		case "hello":
			// This advertises the server's head, not a delivered snapshot.
			connected = true
		case "sync":
			if msg.Catalog.validateFor(s.Browsers) != nil || msg.Catalog.Revision != msg.Revision {
				return connected, ErrReply
			}
			if ctx.Err() != nil {
				return connected, ctx.Err()
			}
			// Validate forbids peers outside enhanced mode. Even a nil
			// list is authoritative and must withdraw old routes.
			if s.OnCatalog != nil {
				s.OnCatalog(msg.Catalog)
			}
			apply(msg.Catalog.Peers)
			*since = msg.Revision
			connected = true
		}
	}
	return connected, ctx.Err()
}

func (s PeerStream) upgrade(ctx context.Context, since uint64, token *[32]byte) (io.ReadWriteCloser, error) {
	return s.openStream(ctx, since, token, "")
}

// Both streams use the same pinned upgrade path through existing reverse
// proxies. Only the purpose subscriber uses a purpose credential.
func (s PeerStream) openStream(ctx context.Context, since uint64, token *[32]byte, watch string) (io.ReadWriteCloser, error) {
	// Refuse userinfo, fragments, non-HTTPS origins, custom paths, or
	// header injection before constructing any request with a bearer.
	prefix, err := CanonicalAPIPrefix(s.APIPrefix)
	if err != nil || ValidateOrigin(s.Origin) != nil || !ValidDeviceID(s.DeviceID) ||
		s.Pin.IsZero() || token == nil || *token == [32]byte{} {
		return nil, ErrUnsupported
	}
	path := prefix + StreamPath
	if since > 0 {
		path += fmt.Sprintf("?since=%d", since)
	}
	tr, err := tlspin.HTTPTransport(s.Pin, tlspin.HTTPOptions{
		KeepAlive: true, Timeout: Timeout, MaxHeaderBytes: 16 << 10, DialContext: s.DialContext,
	})
	if err != nil {
		return nil, err
	}
	defer tr.CloseIdleConnections()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	// Bound a refused upgrade's body as well as its headers. After a 101,
	// RoundTrip has handed off the socket to the caller, outside HTTP.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Origin+path, nil)
	if err != nil {
		return nil, ErrUnsupported
	}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
	req.Header.Set(DeviceHeader, s.DeviceID)
	if watch != "" {
		req.Header.Set(PurposeHeader, watch)
		req.Header.Set("User-Agent", "lazywolf-device-purpose-stream/1")
	} else {
		req.Header.Set(PurposeHeader, "1")
		if s.Browsers {
			declareWindows(req.Header)
		}
		if s.AppPolicy {
			req.Header.Set(AppPolicyHeader, "1")
		}
		if s.ServiceChecks {
			req.Header.Set(ServiceCheckHeader, "1")
		}
		req.Header.Set("User-Agent", "lazywolf-device-catalog-stream/1")
	}
	// RoundTrip does not follow redirects. Its 101 body preserves bytes
	// buffered past the HTTP headers, including a coalesced hello and sync.
	resp, err := tr.RoundTrip(req)
	req.Header.Del("Authorization")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			if watch == "" && resp.StatusCode == http.StatusUnauthorized {
				timer := time.AfterFunc(Timeout, cancel)
				defer timer.Stop()
				if catalogRefusal(resp) {
					return nil, ErrDeviceUnauthorized
				}
			}
			return nil, ErrAuth
		case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusUpgradeRequired:
			return nil, ErrUnsupported
		case http.StatusTooManyRequests:
			return nil, ErrThrottled
		default:
			if watch != "" && resp.StatusCode < 500 {
				return nil, ErrUnsupported
			}
			return nil, ErrUnavailable
		}
	}
	ws, ok := resp.Body.(io.ReadWriteCloser)
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if !ok || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		len(resp.Header.Values("Sec-WebSocket-Accept")) != 1 || resp.Header.Get("Sec-WebSocket-Extensions") != "" ||
		resp.Header.Get("Sec-WebSocket-Protocol") != "" ||
		resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		resp.Body.Close()
		return nil, ErrReply
	}
	return ws, nil
}

func readStreamMessage(ws io.ReadWriteCloser, limit uint64) ([]byte, error) {
	for {
		deadline := time.AfterFunc(35*time.Second, func() { _ = ws.Close() })
		op, payload, err := readStreamFrame(ws, limit)
		deadline.Stop()
		if err != nil {
			return nil, err
		}
		switch op {
		case 0x8:
			return nil, io.EOF
		case 0x9:
			deadline = time.AfterFunc(5*time.Second, func() { _ = ws.Close() })
			err = writePong(ws, payload)
			deadline.Stop()
			if err != nil {
				return nil, err
			}
		case 0x1:
			return payload, nil
		}
	}
}

// The server sends whole unmasked text frames and control frames only.
func readStreamFrame(r io.Reader, limit uint64) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	op := h[0] & 0xf
	n := uint64(h[1])
	if h[0]&0xf0 != 0x80 || n >= 128 || (op != 1 && op != 8 && op != 9 && op != 10) || op >= 8 && n > 125 {
		return 0, nil, ErrReply
	}
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	if n > limit {
		return 0, nil, ErrReply
	}
	payload := make([]byte, n)
	_, err := io.ReadFull(r, payload)
	return op, payload, err
}

func writePong(w io.Writer, payload []byte) error {
	// All client frames must be masked, even an empty pong.
	var frame [6 + 125]byte
	frame[0], frame[1] = 0x8a, 0x80|byte(len(payload))
	if _, err := rand.Read(frame[2:6]); err != nil {
		return err
	}
	for i, b := range payload {
		frame[6+i] = b ^ frame[2+i%4]
	}
	_, err := w.Write(frame[:6+len(payload)])
	return err
}

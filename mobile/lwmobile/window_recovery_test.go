package lwmobile

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

// Each case starts with a single user tap. Keep the real pinned HTTPS
// handshake, websocket framing, image decoder and mobile callbacks in scope.
func openTestWindow(t *testing.T, handler http.HandlerFunc) (*HomeWindow, testWindowListener) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	profile := profileJSON(t, func(m map[string]any) {
		m["catalog_version"] = 1
		m["console_origin"] = server.URL
		m["console_spki_sha256"] = tlspin.Of(server.Certificate()).String()
		m["device_id"] = "dev_0123456789abcdef"
		m["preshared_key"] = true
	})
	key := newKey(t)
	listener := make(testWindowListener, 8)
	w, err := OpenHomeWindow(profile, key, "svc_1234567890abcdef", 390, 780, listener)
	if err != nil || !isZero(key) {
		t.Fatal("failed to open test window or retained key")
	}
	t.Cleanup(w.Close)
	return w, listener
}

func expectWindowEvent(t *testing.T, listener testWindowListener, want string) {
	t.Helper()
	select {
	case got := <-listener:
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("missing %q event", want)
	}
}

func upgradeTestWindow(t *testing.T, rw http.ResponseWriter, r *http.Request) *devicecatalog.WindowSocket {
	t.Helper()
	raw, buf, err := rw.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return nil
	}
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	key := r.Header.Get("Sec-WebSocket-Key")
	accept := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(accept[:]))
	if err := buf.Flush(); err != nil {
		raw.Close()
		t.Error(err)
		return nil
	}
	return devicecatalog.HostWindowSocket(raw)
}

func TestHomeWindowMobileRecovery(t *testing.T) {
	var page bytes.Buffer
	if err := png.Encode(&page, image.NewGray(image.Rect(0, 0, 390, 780))); err != nil {
		t.Fatal(err)
	}
	const action = "{\"kind\":\"backspace\"}"
	var calls, inputs atomic.Int32
	nonces := make(chan string, 4)
	w, events := openTestWindow(t, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != devicecatalog.WindowPath || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") ||
			r.Header.Get(devicecatalog.WindowService) != "svc_1234567890abcdef" || r.Header.Get("Cookie") != "" {
			t.Error("changed admission scope")
		}
		nonces <- r.Header.Get("Sec-WebSocket-Key")
		switch calls.Add(1) {
		case 1:
			rw.WriteHeader(http.StatusConflict) // legacy host still cleaning up
			return
		case 2:
			rw.WriteHeader(http.StatusBadGateway)
			return
		case 3:
		default:
			t.Error("replayed an admitted session")
			return
		}
		ws := upgradeTestWindow(t, rw, r)
		if ws == nil {
			return
		}
		defer ws.Close()
		if err := ws.WriteMessage(page.Bytes()); err != nil {
			t.Error(err)
			return
		}
		b, err := ws.ReadMessage()
		if err != nil || string(b) != action {
			t.Error("missing or invalid input")
			return
		}
		inputs.Add(1)
		// Lose the reply. The client must not attempt the action again.
	})
	expectWindowEvent(t, events, "frame")
	if err := w.Send(action); err != nil {
		t.Fatal(err)
	}
	expectWindowEvent(t, events, "disconnected")
	if calls.Load() != 3 || inputs.Load() != 1 || w.Send(action) == nil {
		t.Fatal("incorrect retry or replay")
	}
	a, b, c := <-nonces, <-nonces, <-nonces
	if a == "" || b == "" || c == "" || a == b || b == c || a == c {
		t.Fatal("missing or repeated upgrade nonce")
	}
}

func TestHomeWindowMobileStopConditions(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		wait     bool
		want     string
		attempts int32
	}{
		{"denied", 401, false, "denied", 1},
		{"revoked", 403, false, "denied", 1},
		{"throttled", 429, false, "throttled", 1},
		{"active", 409, true, "busy", 1},
		{"maintenance", 503, true, "unavailable", 1},
		{"invalid upgrade", 101, false, "unavailable", 1},
		{"no first frame", 0, false, "first_frame", 1},
		{"bounded gateway failure", 504, false, "unavailable", 3},
		{"reset then revoked", -1, false, "denied", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			_, events := openTestWindow(t, func(rw http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if tc.wait {
					rw.Header().Set("Retry-After", "2")
				}
				switch tc.status {
				case -1:
					if n == 1 {
						panic(http.ErrAbortHandler)
					}
					rw.WriteHeader(http.StatusForbidden)
				case 0:
					if ws := upgradeTestWindow(t, rw, r); ws != nil {
						ws.Close()
					}
				default:
					rw.WriteHeader(tc.status)
				}
			})
			expectWindowEvent(t, events, tc.want)
			if calls.Load() != tc.attempts {
				t.Fatalf("got %d requests, want %d", calls.Load(), tc.attempts)
			}
		})
	}
}

func TestHomeWindowMobileCloseDuringRetry(t *testing.T) {
	var calls atomic.Int32
	first := make(chan struct{})
	w, events := openTestWindow(t, func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusBadGateway)
		rw.(http.Flusher).Flush()
		if calls.Add(1) == 1 {
			close(first)
		}
	})
	select {
	case <-first:
	case <-time.After(4 * time.Second):
		t.Fatal("no initial request")
	}
	w.Close()
	select {
	case <-events:
		t.Fatal("local close emitted a callback")
	case <-time.After(550 * time.Millisecond):
	}
	if calls.Load() != 1 {
		t.Fatal("retried after local close")
	}
}

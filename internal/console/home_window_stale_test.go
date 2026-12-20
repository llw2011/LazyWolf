package console

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/homebrowser"
	"lazywolf/internal/store"
)

type pipeWindowWriter struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (w pipeWindowWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

type staleTestSurface struct {
	delayedWindow
	closed bool
}

func (s *staleTestSurface) Close() error {
	s.closed = true
	return nil
}

// A proxy can keep accepting writes after the phone has disappeared. Drain
// all outbound frames without closing the wire or sending any inbound data.
// Then reopen on the same grant and show that idle viewers answering Pings
// remain connected for longer than the observed silent-peer lifetime.
func TestHomeWindowSilentPeerReleasesSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts, d, catalog := catalogFixture(t)
		defer ts.srv.Close()
		sv := addWindow(t, ts, d.ID, catalog, 8123, store.KindDynamicBrowser)
		psk, err := ts.st.DevicePSK(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer psk.Zero()
		token, err := devicecatalog.DeriveWindowToken(psk, ts.st.ServerPublicKey(), d.ID, sv.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(token[:])
		var nonce [16]byte
		request := func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7660"+devicecatalog.WindowPath, nil)
			r.Header.Set(devicecatalog.DeviceHeader, d.ID)
			r.Header.Set(devicecatalog.WindowService, sv.ID)
			r.Header.Set(devicecatalog.WindowViewport, "390x780")
			r.Header.Set(devicecatalog.BrowserHeader, "1")
			r.Header.Set(devicecatalog.DynamicHeader, "1")
			r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Sec-WebSocket-Version", "13")
			nonce[0]++
			r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(nonce[:]))
			return r
		}
		available := func() bool { return true }
		assertBusy := func() {
			t.Helper()
			w := httptest.NewRecorder()
			ts.srv.openDeviceWindow(w, request(), false, nil, available)
			if w.Code != http.StatusConflict || w.Header().Get("Retry-After") != "2" {
				t.Fatalf("duplicate request did not respect active viewer: %d", w.Code)
			}
		}

		var silentLifetime time.Duration
		for _, phase := range []string{"silent", "active", "shutdown"} {
			if phase == "shutdown" {
				// Only this fixture's grant was withdrawn in the previous phase.
				if err := ts.st.AddGrant(d.ID, sv.ID); err != nil {
					t.Fatal(err)
				}
			}
			server, peer := net.Pipe()
			defer peer.Close()
			start := time.Now()
			// A guard well below the session lifetime, not a heartbeat schedule.
			if err := peer.SetDeadline(start.Add(2 * time.Minute)); err != nil {
				t.Fatal(err)
			}
			surface := &staleTestSurface{delayedWindow: delayedWindow{changes: make(chan struct{})}}
			open := func(context.Context, homebrowser.Policy, homebrowser.Viewport) (homebrowser.Surface, error) {
				return surface, nil
			}
			done := make(chan struct{})
			r := request()
			go func() {
				defer close(done)
				defer server.Close()
				ts.srv.openDeviceWindow(pipeWindowWriter{httptest.NewRecorder(), server}, r, false, open, available)
			}()
			reader := bufio.NewReader(peer)
			resp, err := http.ReadResponse(reader, r)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("window upgrade failed: %d", resp.StatusCode)
			}
			if op, frame, err := readWSText(reader); err != nil || op != 2 || len(frame) == 0 {
				t.Fatal("missing initial frame")
			}
			assertBusy()
			pings := 0
			for {
				if phase == "shutdown" {
					// Consume the header only. The Ping payload is still
					// blocked on the pipe when shutdown interrupts the writer.
					if h, err := reader.Peek(2); err != nil || h[0] != 0x89 || h[1] != 8 {
						t.Fatal("missing ping header")
					}
					synctest.Wait()
					ts.srv.Close()
					break
				}
				op, payload, err := readWSText(reader)
				if phase == "silent" && err == io.EOF && pings > 0 {
					silentLifetime = time.Since(start)
					if pings != 1 || silentLifetime != windowPingInterval+windowPongWait {
						t.Fatalf("silent peer survived the first unanswered ping: %d pings in %v", pings, silentLifetime)
					}
					break
				}
				if err != nil || op != 9 || len(payload) != 8 {
					t.Fatalf("expected ping, phase=%s: opcode %d, error %v", phase, op, err)
				}
				pings++
				if phase == "silent" {
					assertBusy()
					continue
				}
				if time.Since(start) > silentLifetime && time.Since(start) >= time.Minute {
					// A long-lived idle viewer still owns its slot. Revoke
					// while the server is waiting for this particular Pong.
					assertBusy()
					synctest.Wait()
					if err := ts.st.RemoveGrant(d.ID, sv.ID); err != nil {
						t.Fatal(err)
					}
					break
				}
				// Masked Pong with the server's Ping payload.
				pong := []byte{0x8a, 0x80 | byte(len(payload)), 1, 2, 3, 4}
				for i, b := range payload {
					pong = append(pong, b^pong[2+i%4])
				}
				if _, err := peer.Write(pong); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Wait()
			select {
			case <-done:
				if !surface.closed {
					t.Fatal("handler left a renderer alive")
				}
				t.Logf("phase=%s, complete pings=%d, virtual lifetime=%v", phase, pings, time.Since(start))
			default:
				t.Fatalf("handler did not finish promptly in phase %s", phase)
			}
		}
	})
}

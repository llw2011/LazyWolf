package console

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

func streamPurposeKey(t *testing.T, ts *tsrv, id string) [32]byte {
	t.Helper()
	psk, err := ts.st.DevicePSK(id)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	key, err := devicecatalog.DerivePurposeToken(psk, ts.st.ServerPublicKey(), id)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestPurposeStreamCapabilityAndIsolation(t *testing.T) {
	ts, d, catalog := catalogFixtureForPurpose(t, devicecatalog.PurposeOffice)
	defer ts.srv.Close()
	key := streamPurposeKey(t, ts, d.ID)
	defer clear(key[:])
	authorize := func(r *http.Request) {
		r.TLS = &tls.ConnectionState{}
		r.Header.Set(devicecatalog.DeviceHeader, d.ID)
		r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(key[:]))
	}
	for _, method := range []string{"GET", "POST"} {
		var body any
		if method == "POST" {
			body = map[string]string{"target": "home"}
		}
		w := ts.req(method, devicecatalog.PurposePath, body, authorize)
		want(t, w, 200, "")
		if w.Header().Get(devicecatalog.PurposeHeader) != devicecatalog.PurposeWatchHeaderValue {
			t.Fatal("missing purpose subscription capability")
		}
	}
	const path = devicecatalog.StreamPath
	const watch = devicecatalog.PurposeWatchHeaderValue
	request := func(change func(*http.Request)) int {
		return ts.req("GET", path, nil, authorize, func(r *http.Request) {
			r.Header.Set(devicecatalog.PurposeHeader, watch)
			change(r)
		}).Code
	}
	for _, tc := range []struct {
		name   string
		code   int
		change func(*http.Request)
	}{
		{"catalog key", 401, bearer(catalog)},
		{"purpose key on catalog", 401, func(r *http.Request) { r.Header.Set(devicecatalog.PurposeHeader, "1") }},
		{"duplicate", 400, func(r *http.Request) { r.Header.Add(devicecatalog.PurposeHeader, watch) }},
		{"mixed", 400, func(r *http.Request) { r.Header.Add(devicecatalog.PurposeHeader, "1") }},
		{"merged", 400, func(r *http.Request) { r.Header.Set(devicecatalog.PurposeHeader, "1, watch") }},
		{"unknown", 400, func(r *http.Request) { r.Header.Set(devicecatalog.PurposeHeader, "other") }},
		{"app session", 400, func(r *http.Request) { r.Header.Set(devicecatalog.AppPolicyHeader, "1") }},
		{"since", 400, func(r *http.Request) { r.URL.RawQuery = "since=1" }},
		{"empty query", 400, func(r *http.Request) { r.URL.ForceQuery = true }},
		{"body", 400, func(r *http.Request) { r.ContentLength = 1 }},
		{"chunked", 400, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }},
		{"insecure", 403, func(r *http.Request) { r.TLS = nil }},
		{"origin", 403, func(r *http.Request) { r.Header.Set("Origin", "https://example.invalid") }},
		{"cookie", 403, func(r *http.Request) { r.Header.Set("Cookie", "session=invalid") }},
		{"post", 405, func(r *http.Request) { r.Method = http.MethodPost }},
		{"no upgrade", 426, func(*http.Request) {}},
	} {
		if code := request(tc.change); code != tc.code {
			t.Fatalf("%s: HTTP %d, want %d", tc.name, code, tc.code)
		}
	}
}

// Use a pipe and virtual time to exercise actual upgrade and control frames
// without binding a listener, sleeping for expiry or relying on scheduling.
func openPurposePipe(t *testing.T, ts *tsrv, id string, key [32]byte) net.Conn {
	t.Helper()
	defer clear(key[:])
	return openReviewPipe(t, ts, id, key, devicecatalog.PurposeWatchHeaderValue)
}

func openReviewPipe(t *testing.T, ts *tsrv, id string, key [32]byte, watch string) net.Conn {
	t.Helper()
	defer clear(key[:])
	r := httptest.NewRequest("GET", consoleMount+devicecatalog.StreamPath, nil)
	r.TLS, r.Host = &tls.ConnectionState{}, "127.0.0.1:7660"
	handler := ts.srv.Handler()
	if entry := ts.srv.cfg.External; entry != nil {
		handler, r.Host = ts.srv.DeviceHandler(), entry.Address
	}
	r.Header.Set(devicecatalog.DeviceHeader, id)
	r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(key[:]))
	r.Header.Set(devicecatalog.PurposeHeader, watch)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	server, peer := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		handler.ServeHTTP(pipeWindowWriter{httptest.NewRecorder(), server}, r)
	}()
	t.Cleanup(func() {
		peer.Close()
		<-done
	})
	_ = peer.SetDeadline(time.Now().Add(2 * time.Minute))
	reader := bufio.NewReader(peer)
	resp, err := http.ReadResponse(reader, r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("purpose upgrade: %d", resp.StatusCode)
	}
	return &statusTestConn{Conn: peer, reader: reader}
}

func expectPurposeFrame(t *testing.T, c net.Conn, expected devicecatalog.PurposeState) {
	t.Helper()
	want, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	if op, frame, err := readWSText(c); err != nil || op != 1 || !bytes.Equal(frame, want) {
		t.Fatalf("expected only a device purpose snapshot, opcode %d, error %v", op, err)
	}
}

func TestPurposeStreamDecisionsWithoutCatalogChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts, d, _ := catalogFixtureForPurpose(t, devicecatalog.PurposeOffice)
		defer ts.srv.Close()
		ts.srv.cfg.Now = time.Now
		key := streamPurposeKey(t, ts, d.ID)
		defer clear(key[:])
		wire := openPurposePipe(t, ts, d.ID, key)
		expected := devicecatalog.PurposeState{Purpose: "office", CanOffice: true}
		expectPurposeFrame(t, wire, expected)
		if _, err := ts.st.AddDevice("another"); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		// The next frame after an unrelated commit must still be our Pong.
		if _, err := wire.Write([]byte{0x89, 0x81, 1, 2, 3, 4, 'x' ^ 1}); err != nil {
			t.Fatal(err)
		}
		if op, payload, err := readWSText(wire); err != nil || op != 10 || string(payload) != "x" {
			t.Fatal("unrelated change leaked or client ping not answered")
		}
		submit := func() string {
			t.Helper()
			state, err := ts.st.ChangeDevicePurpose(d.ID, key, devicecatalog.PurposeChange{Target: "home"})
			if err != nil || state.Request == nil {
				t.Fatal("missing pending state", err)
			}
			expectPurposeFrame(t, wire, state)
			return state.Request.ID
		}
		if _, err := ts.st.DecidePurpose(d.ID, submit(), "reject", nil, nil); err != nil {
			t.Fatal(err)
		}
		expected.Result = "rejected"
		expectPurposeFrame(t, wire, expected)
		submit()
		app, err := ts.st.AddServiceWithGrants(store.Service{
			Name: "books", TargetHost: "127.0.0.1", Port: 80, TargetPort: 8080, Proto: store.TCP,
		}, "", []string{d.ID})
		if err != nil {
			t.Fatal(err)
		}
		expected.Result = "cancelled"
		expectPurposeFrame(t, wire, expected)
		if _, err := ts.st.DecidePurpose(d.ID, submit(), "approve", []string{app.ID}, []string{app.ApprovalKey()}); err != nil {
			t.Fatal(err)
		}
		expected.Result, expected.Purpose = "approved", "home"
		expectPurposeFrame(t, wire, expected)
		if err := ts.st.RevokeDevice(d.ID); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readWSText(wire); err != io.EOF {
			t.Fatal("revocation did not terminate the subscription", err)
		}
	})
}

func TestExternalPurposeStreamExpiryAndTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts, d := externalFixture(t, "relay.example:443", &TLSInfo{SPKISHA256: strings.Repeat("a", 64)}, func() bool { return true })
		priv, pub := newPub(t)
		defer priv.Zero()
		if err := ts.st.ActivateDevice(d.ID, pub.String()); err != nil {
			t.Fatal(err)
		}
		ts.st.SetClock(time.Now)
		ts.srv.cfg.Now = time.Now
		key := streamPurposeKey(t, ts, d.ID)
		defer clear(key[:])
		state, err := ts.st.ChangeDevicePurpose(d.ID, key, devicecatalog.PurposeChange{Target: "office"})
		if err != nil || state.Request == nil {
			t.Fatal("missing pending state", err)
		}
		time.Sleep(time.Until(state.Request.ExpiresAt) - time.Second)
		wire := openPurposePipe(t, ts, d.ID, key)
		expectPurposeFrame(t, wire, state)
		before := ts.syncCount()
		// Expiry is evaluated when the state is read. Without a timer the
		// open stream is not woken at the deadline; a fresh read after the
		// deadline reports the expired state without a store write.
		time.Sleep(2 * time.Second)
		state.Request, state.Result = nil, "expired"
		again := openPurposePipe(t, ts, d.ID, key)
		expectPurposeFrame(t, again, state)
		if before != ts.syncCount() {
			t.Fatal("expiry caused a store write")
		}
		if op, _, err := readWSText(wire); err != nil || op != 9 {
			t.Fatal("missing WebSocket ping")
		}
		if _, _, err := readWSText(wire); err != io.EOF {
			t.Fatal("silent peer retained its subscription", err)
		}
		ts.srv.Close()
		if _, _, err := readWSText(again); err != io.EOF {
			t.Fatal("server shutdown did not close the stream", err)
		}
	})
}

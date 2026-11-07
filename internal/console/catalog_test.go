package console

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

func catalogFixture(t *testing.T) (*tsrv, store.Device, string) {
	t.Helper()
	ts := newTS(t, true)
	d, err := ts.st.AddDevice("catalog phone")
	if err != nil {
		t.Fatal(err)
	}
	priv, pub := newPub(t)
	defer priv.Zero()
	if err := ts.st.ActivateDevice(d.ID, pub.String()); err != nil {
		t.Fatal(err)
	}
	psk, err := ts.st.DevicePSK(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	token, err := devicecatalog.DeriveToken(psk, ts.st.ServerPublicKey(), d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	return ts, d, base64.RawURLEncoding.EncodeToString(token[:])
}

func catalogReq(ts *tsrv, id, token string, mods ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7660"+devicecatalog.Path, nil)
	r.RemoteAddr = "192.0.2.20:40000"
	r.Header.Set("X-LazyWolf-Device", id)
	r.Header.Set("Authorization", "Bearer "+token)
	for _, mod := range mods {
		mod(r)
	}
	w := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(w, r)
	return w
}

func TestDeviceCatalogPublicFieldsAndLiveGrants(t *testing.T) {
	ts, d, token := catalogFixture(t)
	sv, err := ts.st.AddService(store.Service{Name: "SSH", Port: 22, Proto: store.TCP, TargetHost: "hidden-target.example", TargetPort: 10022})
	if err != nil {
		t.Fatal(err)
	}
	hidden, err := ts.st.AddService(store.Service{Name: "not granted", Port: 3389, Proto: store.TCP, TargetHost: "other-hidden.example", TargetPort: 13389})
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.st.AddGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	w := catalogReq(ts, d.ID, token)
	want(t, w, http.StatusOK, "")
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("catalog may be cached")
	}
	var reply struct {
		Format   string                       `json:"format"`
		Services []map[string]json.RawMessage `json:"services"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || reply.Format != devicecatalog.Format || len(reply.Services) != 1 {
		t.Fatalf("bad catalog shape: %v", err)
	}
	if len(reply.Services[0]) != 5 {
		t.Fatal("catalog contains fields outside the five-field public DTO")
	}
	for _, field := range []string{"id", "name", "virtual_ip", "port", "proto"} {
		if _, ok := reply.Services[0][field]; !ok {
			t.Fatalf("catalog missing public field %s", field)
		}
	}
	for _, private := range []string{sv.TargetHost, hidden.TargetHost, hidden.ID, "target_host", "target_port", "login_protect", token} {
		if strings.Contains(w.Body.String(), private) || strings.Contains(ts.logs.String(), private) {
			t.Fatal("catalog response or log exposed a private field")
		}
	}
	if err := ts.st.RemoveGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	w = catalogReq(ts, d.ID, token)
	want(t, w, http.StatusOK, "")
	if !strings.Contains(w.Body.String(), `"services":[]`) {
		t.Fatal("removed grant was cached, or empty services was null")
	}
	if err := ts.st.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	want(t, catalogReq(ts, d.ID, token), http.StatusUnauthorized, "device_unauthorized")
}

func TestDeviceCatalogBoundary(t *testing.T) {
	cases := []struct {
		name   string
		modify func(*http.Request)
		code   int
	}{
		{"plain HTTP even loopback", func(r *http.Request) { r.TLS = nil; r.RemoteAddr = "127.0.0.1:40000" }, 403},
		{"wrong Host", func(r *http.Request) { r.Host = "untrusted.example:7660" }, 421},
		{"query", func(r *http.Request) { r.URL.RawQuery = "token=must-not-appear" }, 400},
		{"empty query", func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		{"body", func(r *http.Request) { r.ContentLength = 1 }, 400},
		{"POST", func(r *http.Request) { r.Method = http.MethodPost }, 405},
		{"HEAD", func(r *http.Request) { r.Method = http.MethodHead }, 405},
		{"OPTIONS", func(r *http.Request) { r.Method = http.MethodOptions }, 405},
		{"missing token", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"duplicate token", func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) }, 401},
		{"duplicate device", func(r *http.Request) { r.Header.Add("X-LazyWolf-Device", r.Header.Get("X-LazyWolf-Device")) }, 401},
		{"unknown device", func(r *http.Request) { r.Header.Set("X-LazyWolf-Device", "dev_0000000000000000") }, 401},
		{"bad token", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43)) }, 401},
		{"noncanonical token", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 42)+"B") }, 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, d, token := catalogFixture(t)
			w := catalogReq(ts, d.ID, token, tc.modify)
			want(t, w, tc.code, "")
			if strings.Contains(w.Body.String(), token) || strings.Contains(ts.logs.String(), token) || strings.Contains(ts.logs.String(), "must-not-appear") {
				t.Fatal("credential or request contents were echoed")
			}
		})
	}
	// An authenticated administrator cannot stand in for a device, and device
	// credentials cannot authorize the administrator's broad service endpoint.
	ts, d, token := catalogFixture(t)
	ts.login()
	w := catalogReq(ts, d.ID, token, func(r *http.Request) {
		r.Header.Del("Authorization")
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: ts.cookie})
	})
	want(t, w, 401, "device_unauthorized")
	want(t, catalogReq(ts, d.ID, token, func(r *http.Request) { r.URL.Path = "/api/services" }), 401, "unauthenticated")
}

func TestDeviceCatalogRateLimitIsSeparate(t *testing.T) {
	ts, d, token := catalogFixture(t)
	for i := 0; i < 10; i++ {
		want(t, catalogReq(ts, d.ID, strings.Repeat("A", 43)), 401, "device_unauthorized")
	}
	w := catalogReq(ts, d.ID, token)
	want(t, w, 429, "throttled")
	if w.Header().Get("Retry-After") != "60" {
		t.Fatal("missing bounded retry guidance")
	}
	// The independent public-claim limiter has not been charged by catalog traffic.
	if !ts.srv.claimLim.allow("192.0.2.20", ts.clk.now()) {
		t.Fatal("catalog traffic exhausted the claim limiter")
	}
	ts.clk.add(time.Minute)
	want(t, catalogReq(ts, d.ID, token), 200, "")
}

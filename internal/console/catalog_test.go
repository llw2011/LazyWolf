package console

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

func catalogFixture(t *testing.T) (*tsrv, store.Device, string) {
	t.Helper()
	return catalogFixtureForPurpose(t, devicecatalog.PurposeHome)
}
func catalogFixtureForPurpose(t *testing.T, purpose string) (*tsrv, store.Device, string) {
	t.Helper()
	ts := newTS(t, true)
	if purpose == devicecatalog.PurposeOffice {
		settings := ts.st.Settings()
		settings.ConnectPath = store.ConnectPathEnhanced
		if err := ts.st.UpdateSettings(settings); err != nil {
			t.Fatal(err)
		}
	}
	d, err := ts.st.AddDeviceForPurpose("catalog phone", purpose)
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
	r.Header.Set(devicecatalog.AppPolicyHeader, "1")
	r.Header.Set("Authorization", "Bearer "+token)
	for _, mod := range mods {
		mod(r)
	}
	w := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(w, r)
	return w
}

func TestBrowserCapabilityCatalogAndGrantAPI(t *testing.T) {
	ts, d, token := catalogFixture(t)
	defer ts.srv.Close()
	ts.login()
	_, agent := createToken(t, ts, "manager", []string{store.ScopeControl})
	window, err := ts.st.AddService(store.Service{Name: "window", Kind: store.KindDynamicBrowser, Proto: store.TCP, Port: 80, TargetHost: "127.0.0.1", TargetPort: 8080})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/grants/" + d.ID + "/" + window.ID
	check := func(capability string) {
		t.Helper()
		devices := body[[]deviceView](t, ts.req("GET", "/api/devices", nil))
		sync := ts.srv.buildStatusSync(nil)
		if len(devices) != 1 || devices[0].BrowserCapability != capability || len(sync.Devices) != 1 || sync.Devices[0].BrowserCapability != capability {
			t.Fatalf("expected %s in device list and live snapshot", capability)
		}
	}
	check("unknown")
	want(t, ts.req("PUT", path, nil), http.StatusConflict, "browser_capability_unknown")
	static := func(r *http.Request) { r.Header.Set(devicecatalog.BrowserHeader, "1") }
	dynamic := func(r *http.Request) { r.Header.Set(devicecatalog.DynamicHeader, "1") }
	checks := func(r *http.Request) { r.Header.Set(devicecatalog.ServiceCheckHeader, "1") }
	before := ts.srv.live.Revision()
	want(t, catalogReq(ts, d.ID, strings.Repeat("A", 43), static, dynamic), http.StatusUnauthorized, "device_unauthorized")
	want(t, catalogReq(ts, d.ID, token), http.StatusOK, "")
	if ts.srv.live.Revision() != before {
		t.Fatal("failed authentication or a headerless request changed capabilities")
	}
	want(t, catalogReq(ts, d.ID, token, checks), http.StatusOK, "")
	if ts.srv.live.Revision() == before {
		t.Fatal("missing capability notification")
	}
	check("unsupported")
	want(t, ts.req("PUT", path, nil, bearer(agent)), http.StatusConflict, "browser_unsupported")
	want(t, catalogReq(ts, d.ID, token, static), http.StatusOK, "")
	check("static")
	want(t, ts.req("PUT", path, nil), http.StatusConflict, "browser_dynamic_required")
	want(t, catalogReq(ts, d.ID, token, checks, static, dynamic), http.StatusOK, "")
	check("dynamic")
	before = ts.srv.live.Revision()
	want(t, catalogReq(ts, d.ID, token), http.StatusOK, "")
	want(t, catalogReq(ts, d.ID, token, static, dynamic), http.StatusOK, "")
	if ts.srv.live.Revision() != before {
		t.Fatal("duplicate or headerless declarations caused status churn")
	}
	want(t, ts.req("PUT", path, nil, bearer(agent)), http.StatusNoContent, "")
	want(t, catalogReq(ts, d.ID, token, checks), http.StatusOK, "")
	check("unsupported")
	if len(ts.st.Grants()) != 1 {
		t.Fatal("client change removed existing grant")
	}
	want(t, ts.req("DELETE", path, nil, bearer(agent)), http.StatusNoContent, "")
	want(t, ts.req("PUT", path, nil), http.StatusConflict, "browser_unsupported")
}

func TestBrowserCapabilityAuthenticatedStreams(t *testing.T) {
	ts, d, _ := catalogFixture(t)
	defer ts.srv.Close()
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
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), true)] = true
	h.StartTLS()
	defer h.Close()
	for _, tc := range []struct {
		checks, viewer bool
		want           string
	}{
		{true, false, "unsupported"},
		{true, true, "dashboard"},
		{false, false, "dashboard"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		first := make(chan struct{}, 1)
		stream := devicecatalog.PeerStream{
			Origin: h.URL, Pin: tlspin.Of(h.Certificate()), DeviceID: d.ID,
			ServiceChecks: tc.checks, Browsers: tc.viewer,
			OnCatalog: func(devicecatalog.Reply) {
				select {
				case first <- struct{}{}:
				default:
				}
			},
		}
		done := make(chan struct{})
		go func() { defer close(done); stream.Watch(ctx, token, nil) }()
		select {
		case <-first:
		case <-ctx.Done():
			t.Error("missing authenticated catalog snapshot")
		}
		cancel()
		<-done
		if got := ts.st.BrowserCapability(d.ID); got != tc.want {
			t.Fatalf("catalog subscription capability %q, want %q", got, tc.want)
		}
	}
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

func enhancedCatalogFixture(t *testing.T) (*tsrv, store.Device, store.Device, string) {
	t.Helper()
	ts, viewer, token := catalogFixtureForPurpose(t, devicecatalog.PurposeOffice)
	settings := ts.st.Settings()
	settings.ConnectPath = store.ConnectPathEnhanced
	settings.Endpoint = "203.0.113.10:51820"
	if err := ts.st.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	peer, err := ts.st.AddDeviceForPurpose("desktop", devicecatalog.PurposeOffice)
	if err != nil {
		t.Fatal(err)
	}
	priv, pub := newPub(t)
	defer priv.Zero()
	if err := ts.st.ActivateDevice(peer.ID, pub.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ts.st.BeginAppSession(viewer.ID))
	t.Cleanup(ts.st.BeginAppSession(peer.ID))
	if _, err := ts.st.AddServiceWithGrants(store.Service{Name: "shared web", Port: 8080, Proto: store.TCP, TargetPort: 8080}, peer.ID, []string{viewer.ID}); err != nil {
		t.Fatal(err)
	}
	return ts, viewer, peer, token
}

func checkObservedCatalog(t *testing.T, ts *tsrv, viewerID, token string, statuses []PeerStatus, expected []string) {
	t.Helper()
	ts.rt.mu.Lock()
	ts.rt.status.Peers = statuses
	ts.rt.mu.Unlock()
	w := catalogReq(ts, viewerID, token)
	want(t, w, http.StatusOK, "")
	var reply devicecatalog.Reply
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if err := reply.Validate(); err != nil || len(reply.Peers) != 1 {
		t.Fatalf("invalid catalog: %v, peers=%d", err, len(reply.Peers))
	}
	got := reply.Peers[0]
	if got.Endpoint != expected[0] || !slices.Equal(got.Endpoints, expected) {
		t.Fatalf("primary=%q candidates=%v, want %v", got.Endpoint, got.Endpoints, expected)
	}
}

func TestCatalogPrivateHubUsesOnlyRecentObservedPort(t *testing.T) {
	ts, viewer, peer, token := enhancedCatalogFixture(t)
	const self, remote, mapped = "10.2.1.1:4500", "192.168.44.8:59001", "203.0.113.10:59001"
	ts.srv.setPunchEndpoints(viewer.ID, []string{self})
	ts.srv.setPunchEndpoints(peer.ID, []string{"192.168.44.8:4000", "192.168.44.7:4000", "10.7.7.1:5000"})
	now := ts.clk.now()
	stale := now.Add(-peerOnlineWindow)
	for _, tc := range []struct {
		name             string
		viewerHS, peerHS *time.Time
		observed         string
		want             []string
	}{
		{"fresh", &now, &now, remote, []string{remote, mapped}},
		{"port changed", &now, &now, "192.168.44.8:59002", []string{"192.168.44.8:59002", "203.0.113.10:59002"}},
		{"viewer never authenticated", nil, &now, remote, []string{mapped}},
		{"peer never authenticated", &now, nil, remote, []string{mapped}},
		{"expired viewer", &stale, &now, remote, []string{mapped}},
		{"expired peer", &now, &stale, remote, []string{mapped}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkObservedCatalog(t, ts, viewer.ID, token, []PeerStatus{
				{DeviceID: viewer.ID, Endpoint: self, LastHandshake: tc.viewerHS},
				{DeviceID: peer.ID, Endpoint: tc.observed, LastHandshake: tc.peerHS},
			}, tc.want)
		})
	}
}

func TestCatalogSameWANUsesOnlyRecentObservedPort(t *testing.T) {
	ts, viewer, peer, token := enhancedCatalogFixture(t)
	const self, remote, lan = "198.51.100.20:4500", "198.51.100.20:52123", "10.2.0.1:4000"
	ts.srv.setPunchEndpoints(viewer.ID, []string{"10.3.0.1:4500"})
	// Same-WAN self-reports include the viewer's own port and an arbitrary
	// third port. Neither is trusted, even when both peers are online.
	ts.srv.setPunchEndpoints(peer.ID, []string{self, "198.51.100.20:4600", lan})
	now := ts.clk.now()
	stale, future := now.Add(-peerOnlineWindow), now.Add(time.Second)
	for _, tc := range []struct {
		name             string
		viewerHS, peerHS *time.Time
		observed         string
		want             []string
	}{
		{"fresh", &now, &now, remote, []string{lan, remote}},
		{"new mapping", &now, &now, "198.51.100.20:59234", []string{lan, "198.51.100.20:59234"}},
		{"own port", &now, &now, self, []string{lan}},
		{"peer never authenticated", &now, nil, remote, []string{lan}},
		{"viewer never authenticated", nil, &now, remote, []string{lan}},
		{"expired viewer", &stale, &now, remote, []string{lan}},
		{"expired peer", &now, &stale, remote, []string{lan}},
		{"future timestamp", &now, &future, remote, []string{lan}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkObservedCatalog(t, ts, viewer.ID, token, []PeerStatus{
				{DeviceID: viewer.ID, Endpoint: self, LastHandshake: tc.viewerHS},
				{DeviceID: peer.ID, Endpoint: tc.observed, LastHandshake: tc.peerHS},
			}, tc.want)
		})
	}
}

func TestCatalogFullInterfaceListDoesNotHidePublicPort(t *testing.T) {
	ts, viewer, peer, token := enhancedCatalogFixture(t)
	reported := make([]string, devicecatalog.MaxPunchEndpoints)
	for i := range reported {
		reported[i] = fmt.Sprintf("10.2.%d.1:4000", i)
	}
	ts.srv.setPunchEndpoints(peer.ID, reported)
	ts.srv.setPunchEndpoints(viewer.ID, []string{"10.3.0.1:4500"})
	for _, tc := range []struct{ observed, want string }{
		{"198.51.100.20:5000", "198.51.100.20:5000"},
		{"198.51.100.20:5001", "198.51.100.20:5001"},
		{"10.2.7.2:5002", "203.0.113.10:5002"},
	} {
		ts.rt.mu.Lock()
		ts.rt.status.Peers = []PeerStatus{
			{DeviceID: viewer.ID, Endpoint: "192.0.2.10:4500"},
			{DeviceID: peer.ID, Endpoint: tc.observed},
		}
		ts.rt.mu.Unlock()
		w := catalogReq(ts, viewer.ID, token)
		want(t, w, http.StatusOK, "")
		var reply devicecatalog.Reply
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		if err := reply.Validate(); err != nil || len(reply.Peers) != 1 {
			t.Fatalf("invalid peer catalog: %v, peers=%d", err, len(reply.Peers))
		}
		got := reply.Peers[0]
		if got.Endpoint != tc.want || len(got.Endpoints) != 1 || got.Endpoints[0] != tc.want {
			t.Fatalf("expected only %s, got %q %v", tc.want, got.Endpoint, got.Endpoints)
		}
	}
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
	// A present Bearer credential is exclusive agent authentication; a
	// device-catalog token is not an agent token and cannot call admin APIs.
	want(t, catalogReq(ts, d.ID, token, func(r *http.Request) { r.URL.Path = "/api/services" }), 401, "invalid_token")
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

// Both desktop and phone subscribe to this stream. Exercise a real console,
// store and pinned WebSocket, including the handshake after device revocation.
func TestDeviceCatalogLiveRemovalAndDeviceRevocation(t *testing.T) {
	ts, viewer, encoded := catalogFixture(t)
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), true)] = true
	h.StartTLS()
	defer h.Close()
	defer ts.srv.Close()
	service, err := ts.st.AddService(store.Service{Name: "Echo", Port: 22, Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: 10222})
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.st.AddGrant(viewer.ID, service.ID); err != nil {
		t.Fatal(err)
	}
	var token [32]byte
	defer clear(token[:])
	if n, err := base64.RawURLEncoding.Decode(token[:], []byte(encoded)); err != nil || n != len(token) {
		t.Fatal("invalid fixture credential")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	events := make(chan devicecatalog.Reply, 10)
	done := make(chan bool, 1)
	stream := devicecatalog.PeerStream{
		Origin: h.URL, DeviceID: viewer.ID, Pin: tlspin.Of(h.Certificate()), Browsers: true,
		OnCatalog: func(r devicecatalog.Reply) {
			select {
			case events <- r:
			case <-ctx.Done():
			}
		},
	}
	go func(key [32]byte) {
		defer clear(key[:])
		denied := false
		stream.OnDisconnect = func(err error) {
			denied = errors.Is(err, devicecatalog.ErrDeviceUnauthorized)
		}
		stream.Watch(ctx, key, nil)
		done <- denied
	}(token)
	await := func(count int) {
		t.Helper()
		for {
			select {
			case r := <-events:
				if r.Format != devicecatalog.Format {
					t.Fatal("a grant change was confused with device revocation")
				}
				if len(r.Services) == count {
					return
				}
			case <-ctx.Done():
				t.Fatalf("missing live catalog with %d grants", count)
			}
		}
	}
	await(1)
	if err := ts.st.RemoveGrant(viewer.ID, service.ID); err != nil {
		t.Fatal(err)
	}
	await(0)
	if err := ts.st.AddGrant(viewer.ID, service.ID); err != nil {
		t.Fatal(err)
	}
	await(1)
	if err := ts.st.RevokeDevice(viewer.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case denied := <-done:
		if !denied {
			t.Fatal("stream ended without a confirmed device refusal")
		}
	case <-ctx.Done():
		t.Fatal("revoked device subscription did not end")
	}
}

func TestDeviceCatalogLegacyReconnectReplacesEqualRevision(t *testing.T) {
	ts, viewer, _, token := enhancedCatalogFixture(t)
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), true)] = true
	h.StartTLS()
	defer h.Close()
	defer ts.srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), "GET", fmt.Sprintf("%s%s?since=%d", h.URL, devicecatalog.StreamPath, ts.srv.catalogLive.Revision()), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(devicecatalog.DeviceHeader, viewer.ID)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	h.Client().Timeout = 3 * time.Second
	resp, err := h.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("catalog stream status %d", resp.StatusCode)
	}
	for _, kind := range []string{"hello", "sync"} {
		_, payload, err := readWSText(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		var frame struct {
			Type    string
			Catalog devicecatalog.Reply
		}
		if json.Unmarshal(payload, &frame) != nil || frame.Type != kind {
			t.Fatalf("missing %s frame", kind)
		}
		if kind == "sync" && (len(frame.Catalog.Services) != 1 || len(frame.Catalog.Peers)+len(frame.Catalog.Routes)+len(frame.Catalog.Published) != 0) {
			t.Fatal("legacy reconnect must replace peers with a VIP-only catalog")
		}
	}
}

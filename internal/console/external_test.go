package console

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/ota"
	"lazywolf/internal/store"
)

func externalFixture(t *testing.T, address string, info *TLSInfo, ready func() bool, mods ...func(*Config)) (*tsrv, store.Device) {
	t.Helper()
	ts, d := claimTS(t, func(cfg *Config) {
		cfg.TLS, cfg.TLSInfo = true, info
		cfg.External = &ExternalEntry{Address: address, Ready: ready}
		for _, mod := range mods {
			mod(cfg)
		}
		cfg.CertForURL = func(string) (*TLSInfo, error) {
			t.Fatal("external invite tried to probe a public certificate")
			return nil, nil
		}
		set := cfg.Store.Settings()
		set.ConnectPath = store.ConnectPathEnhanced
		if err := cfg.Store.UpdateSettings(set); err != nil {
			t.Fatal(err)
		}
		secret, err := cfg.Store.EnsureRelaySecret()
		if err != nil {
			t.Fatal(err)
		}
		clear(secret)
	})
	t.Cleanup(ts.srv.Close)
	return ts, d
}

func TestExternalEntryLivePairing(t *testing.T) {
	var current *ExternalEntry
	ts, d := externalFixture(t, "", &TLSInfo{SPKISHA256: strings.Repeat("b", 64)}, nil, func(cfg *Config) {
		cfg.External = nil
		cfg.ExternalSource = func() *ExternalEntry { return current }
	})
	entry := ts.srv.DeviceHandler()
	check := func(host string, status int) {
		t.Helper()
		r := httptest.NewRequest("GET", devicecatalog.Path, nil)
		r.Host, r.TLS = host, &tls.ConnectionState{}
		w := httptest.NewRecorder()
		entry.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("live entry returned HTTP %d, want %d", w.Code, status)
		}
	}
	const first = "relay.example:443"
	check(first, 421)
	current = &ExternalEntry{Address: first, Ready: func() bool { return true }}
	check(first, 401)
	c := ts.openClaim(d.ID, "link")
	if !slices.Equal(c.URLs, []string{"https://" + first + c.Path}) {
		t.Fatal("live pairing not used")
	}
	for _, invalid := range []string{"relay.example", "relay.example:443/path", "127.0.0.1:7660"} {
		current = &ExternalEntry{Address: invalid, Ready: func() bool { return true }}
		check(invalid, 421)
		w := ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "link"})
		want(t, w, 503, "relay_unavailable")
	}
	current = &ExternalEntry{Address: "other.example:443", Ready: func() bool { return true }}
	check(first, 421)
	check(current.Address, 401)
	current = nil
	check("other.example:443", 421)
}

func TestExternalEntryPinnedInviteAndCatalog(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	home := &httptest.Server{Listener: ln, Config: &http.Server{Handler: mux}}
	home.StartTLS()
	defer home.Close()
	address := ln.Addr().String()
	info := tlsInfoFromCert(home.Certificate())
	ts, d := externalFixture(t, address, info, func() bool { return true })
	entry := ts.srv.DeviceHandler()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Even when the transport peer is loopback, these belong to the
		// remote device. A trusted value of 7660 would drop the API mount.
		r.Header.Set("X-Forwarded-Port", "7660")
		entry.ServeHTTP(w, r)
	})

	c := ts.openClaim(d.ID, "link")
	if !slices.Equal(c.URLs, []string{home.URL + c.Path}) || len(c.QRs) != 1 || len(c.QRs[0].PNG) == 0 ||
		c.TLS == nil || c.TLS.SPKISHA256 != info.SPKISHA256 {
		t.Fatal("expected only the external invite, QR and home pin")
	}
	url, pin, err := claimclient.ResolveInput(c.QRs[0].URI, "")
	if err != nil || url != c.URLs[0] || pin.String() != info.SPKISHA256 {
		t.Fatal("invalid app invitation")
	}
	link, err := claimclient.ParseLink(url)
	if err != nil {
		t.Fatal(err)
	}
	hc, err := claimclient.NewHTTPClient(pin, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer hc.CloseIdleConnections()
	resp, err := hc.Get(url)
	if err != nil {
		t.Fatal("pinned invitation probe failed")
	}
	page, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || bytes.Contains(page, []byte("<form")) {
		t.Fatal("device invitation must not offer a private key download")
	}
	resp, err = hc.Post(url, "application/x-www-form-urlencoded", strings.NewReader("confirm=1"))
	if err != nil {
		t.Fatal("private key request failed at transport")
	}
	resp.Body.Close()
	if resp.StatusCode != 400 || !claimOpen(t, ts, c.ID) {
		t.Fatal("browser download must be rejected without consuming the invite")
	}
	priv, pub := newPub(t)
	defer priv.Zero()
	rep, err := claimclient.ClaimKey(t.Context(), hc, link, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer rep.Zero()
	secret, err := ts.st.RelaySecret()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	if rep.DeviceID != d.ID || rep.Path != "relay-tls" || rep.Relay == nil || rep.Relay.URL != address ||
		rep.Relay.SPKISHA256 != pin.String() || !bytes.Equal(rep.Relay.Secret, secret) {
		t.Fatal("expected home-pinned relay and the existing LWRP credential")
	}
	wantEndpoints := []string{"relay://" + address, testEndpoint}
	if !slices.Equal(rep.Endpoints, wantEndpoints) || !slices.Equal(claimclient.Endpoints(link.Hostname, rep.Endpoints), wantEndpoints) {
		t.Fatal("external entry must not synthesize a direct UDP endpoint at the relay")
	}
	if err := claimclient.Probe(t.Context(), hc, link); err == nil {
		t.Fatal("used invite still valid")
	}
	if rep.APIPrefix != consoleMount {
		t.Fatal("expected the public API mount")
	}
	catalog, prefix, err := devicecatalog.FetchWithPrefix(t.Context(), home.URL, rep.APIPrefix, pin, d.ID, rep.ServerPublicKey, rep.PresharedKey)
	if err != nil || prefix != rep.APIPrefix || catalog.ConnectPath != store.ConnectPathEnhanced {
		t.Fatalf("device catalog failed: %v", err)
	}
	token, err := devicecatalog.DeriveToken(rep.PresharedKey, rep.ServerPublicKey, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	req, err := http.NewRequestWithContext(t.Context(), "GET", home.URL+prefix+devicecatalog.StreamPath+"?since=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
	req.Header.Set(devicecatalog.DeviceHeader, d.ID)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	home.Client().Timeout = 5 * time.Second
	stream, err := home.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if stream.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("catalog stream status %d", stream.StatusCode)
	}
	for _, kind := range []string{"hello", "sync"} {
		_, data, err := readWSText(stream.Body)
		var frame struct{ Type string }
		if err != nil || json.Unmarshal(data, &frame) != nil || frame.Type != kind {
			t.Fatalf("missing external catalog frame %s", kind)
		}
	}
}

func TestExternalEntryUnavailableDoesNotReplaceInvite(t *testing.T) {
	ready := true
	ts, d := externalFixture(t, "relay.example:443", &TLSInfo{SPKISHA256: strings.Repeat("1", 64)}, func() bool { return ready })
	first := ts.openClaim(d.ID, "link")
	deny := func() {
		t.Helper()
		w := ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "link"})
		want(t, w, 503, "relay_unavailable")
		if !claimOpen(t, ts, first.ID) {
			t.Fatal("blocked creation invalidated the original invite")
		}
	}
	ready = false
	deny()
	ready = true
	set := ts.st.Settings()
	set.ConnectPath = store.ConnectPathDirect
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	deny()
	set.ConnectPath = store.ConnectPathEnhanced
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if err := ts.st.SetRelaySecret(nil); err != nil {
		t.Fatal(err)
	}
	deny()
}

func TestExternalEntryRelayOnlyAndSeparateClaimNamespaces(t *testing.T) {
	const addr = "relay.example:443"
	ts, d := externalFixture(t, addr, &TLSInfo{SPKISHA256: strings.Repeat("1", 64)}, func() bool { return true })
	set := ts.st.Settings()
	set.Endpoint = ""
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if v := body[settingsView](t, ts.req("GET", "/api/settings", nil)); !v.RelayInvites || v.RelayAdmin {
		t.Fatal("device invite availability should not expose relay administration")
	}
	c := ts.openClaim(d.ID, "link")
	if !c.AppOnly || ts.st.Settings().Endpoint != "" {
		t.Fatal("external invite unexpectedly required a UDP address")
	}
	want(t, ts.claimReq("GET", c.Path, ""), 404, "")
	priv, pub := newPub(t)
	defer priv.Zero()
	r := httptest.NewRequest(http.MethodPost, c.Path, strings.NewReader(keyForm(pub.String())))
	r.Host, r.TLS = addr, &tls.ConnectionState{}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	ts.srv.DeviceHandler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("relay-only claim failed: HTTP %d", w.Code)
	}
	reply := body[testClaimReply](t, w)
	if reply.Path != "relay-tls" || reply.Relay == nil || !slices.Equal(reply.Endpoints, []string{"relay://" + addr}) {
		t.Fatal("relay-only invitation advertised a non-relay candidate")
	}
}

func TestExternalEntryIsolation(t *testing.T) {
	const host = "relay.example:443"
	ts, d := externalFixture(t, host, &TLSInfo{SPKISHA256: strings.Repeat("a", 64)}, func() bool { return true })
	claim := ts.openClaim(d.ID, "link")
	entry := ts.srv.DeviceHandler()
	_, agent := createToken(t, ts, "operator", []string{store.ScopeControl})
	check := func(method, path string, code int, mods ...func(*http.Request)) {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Host, r.TLS = host, &tls.ConnectionState{}
		r.RemoteAddr = "127.0.0.1:10101"
		r.Header.Set("X-Forwarded-Host", "127.0.0.1:7660")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Port", "7660")
		for _, mod := range mods {
			mod(r)
		}
		w := httptest.NewRecorder()
		entry.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("device route returned HTTP %d, want %d", w.Code, code)
		}
	}
	for _, path := range []string{"/", "/lazywolf/", "/lazywolf/admin/", "/app.js", "/api/setup", "/api/login", "/api/session",
		"/api/devices", "/api/settings", "/api/updates", "/api/status", "/api/agents", "/api/device/services/",
		"/lazywolf/api/settings", "/api/device/services/../login", consoleMount + claim.Path} {
		check("GET", path, 404, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: SessionCookie, Value: ts.cookie})
			r.Header.Set("Authorization", "Bearer "+agent)
		})
	}
	check("POST", "/api/setup", 404)
	check("GET", claim.Path, 200, func(r *http.Request) { r.Host = "RELAY.EXAMPLE" })
	check("GET", claim.Path, 421, func(r *http.Request) { r.TLS = nil })
	for _, bad := range []string{"127.0.0.1:7660", "localhost", "example:443", "relay.example:444", "[relay.example]"} {
		check("GET", claim.Path, 421, func(r *http.Request) { r.Host = bad })
	}
	for _, path := range []string{"https://" + host + claim.Path, claim.Path + "?", claim.Path + "?confirm=1",
		"/api/device/%73ervices", "/api/device/updates/android-arm64%2Ffake", devicecatalog.StreamPath + "?since=2&x=3"} {
		check("GET", path, 400)
	}
	upgrade := func(r *http.Request) {
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
	}
	check("GET", claim.Path, 400, upgrade)
	check("GET", devicecatalog.Path, 400, upgrade)
	check("GET", devicecatalog.StreamPath, 400, upgrade, func(r *http.Request) { r.Header.Set("Upgrade", "h2c") })
	check("GET", devicecatalog.StreamPath+"?since=2", 401, upgrade)
	check("GET", devicecatalog.Path, 401)
	check("GET", devicecatalog.PurposePath, 401)
	check("GET", deviceUpdatesPath+ota.Android, 401)
	check("POST", devicecatalog.PunchPath, 401)
	check("GET", devicecatalog.WindowPath, 400, upgrade) // missing viewport
	w := ts.req("GET", "/api/session", nil, func(r *http.Request) { r.Host, r.TLS = host, &tls.ConnectionState{} })
	want(t, w, 421, "bad_host")
}

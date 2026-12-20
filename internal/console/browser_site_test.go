package console

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"lazywolf/internal/audit"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/homebrowser/browserhost"
	"lazywolf/internal/store"
)

// An appliance with a self-signed certificate and no ECDHE. Verification
// failures must not send an HTTP request or alter a live grant.
func TestBrowserSiteCertificateReview(t *testing.T) {
	ts, d, catalog := catalogFixture(t)
	sv := addWindow(t, ts, d.ID, catalog, 8123, store.KindDynamicBrowser)
	ts.login()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	site := &httptest.Server{
		Listener: l,
		TLS:      &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}},
		Config: &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.TLS == nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Error("wrong TLS or request")
			}
			switch r.URL.Path {
			case "/":
				http.Redirect(w, r, "/go.html", 302)
			case "/go.html":
				_, _ = io.WriteString(w, `<html><script>window.location.replace('/ready.html')</script></html>`)
			case "/ready.html":
				_, _ = io.WriteString(w, "<html>private page</html>")
			default:
				w.WriteHeader(404)
			}
		})},
	}
	site.StartTLS()
	t.Cleanup(site.Close)
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	digest := sha256.Sum256(site.Certificate().Raw)
	pin := hex.EncodeToString(digest[:])
	path := "/api/services/" + sv.ID
	grants := ts.st.Grants()
	change := store.BrowserSiteChange{TargetHost: "127.0.0.1", TargetPort: port, BrowserHTTPS: true,
		ApprovalKey: sv.ApprovalKey(), DeviceIDs: []string{d.ID}}
	edit := func() *httptest.ResponseRecorder { return ts.req("PUT", path+"/browser-site", change) }
	w := edit()
	want(t, w, 422, "browser_cert_required")
	review := body[struct {
		Certificate browserhost.CertificateError `json:"certificate"`
	}](t, w).Certificate
	if review.SHA256 != pin || review.Expired || review.Changed || review.Host != change.TargetHost || review.Port != port {
		t.Fatal("review did not identify the leaf")
	}
	change.BrowserCertSHA256 = strings.Repeat("a", 64)
	want(t, edit(), 422, "browser_cert_changed")
	change.BrowserCertSHA256 = pin
	change.BrowserAllowExpired = true
	want(t, edit(), 422, "browser_cert_required")
	if before, _ := ts.st.Service(sv.ID); before.ApprovalKey() != change.ApprovalKey || hits.Load() != 0 {
		t.Fatal("connected or saved before approval")
	}
	change.BrowserAllowExpired = false
	w = edit()
	want(t, w, 200, "")
	updated := body[serviceView](t, w)
	if !updated.BrowserHTTPS || updated.BrowserCertSHA256 != pin || updated.ApprovalKey == change.ApprovalKey || !slices.Equal(ts.st.Grants(), grants) || hits.Load() != 3 {
		t.Fatal("wrong grant or check")
	}
	w = ts.req("POST", path+"/check-site", map[string]string{"approval_key": updated.ApprovalKey})
	want(t, w, 200, "")
	if hits.Load() != 6 || strings.Contains(w.Body.String(), "private page") || strings.Contains(ts.logs.String(), pin) {
		t.Fatal("page not checked securely")
	}
	if d, _ := json.Marshal(toAgentServiceView(updated)); bytes.Contains(d, []byte(pin)) {
		t.Fatal("pin in agent catalog")
	}
}

func landingFixture(t *testing.T, serve http.HandlerFunc) uint16 {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: l, Config: &http.Server{Handler: serve}}
	server.Start()
	t.Cleanup(server.Close)
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

func TestBrowserSiteReviewAndReplace(t *testing.T) {
	ts, d, catalog := catalogFixture(t)
	sv := addWindow(t, ts, d.ID, catalog, 8123, store.KindDynamicBrowser)
	ts.login()
	_, agent := createToken(t, ts, "operator", []string{store.ScopeControl})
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
	old, err := ts.st.OpenBrowserSiteGrant(d.ID, sv.ID, token, devicecatalog.DynamicWindows)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	port := landingFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.RequestURI != "/" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("check forwarded a credential or visited the wrong page")
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>private body</html>"))
	})
	path := "/api/services/" + sv.ID
	change := store.BrowserSiteChange{TargetHost: "127.0.0.1", TargetPort: port, ApprovalKey: sv.ApprovalKey(), DeviceIDs: []string{d.ID}}
	grants := ts.st.Grants()
	start := ts.syncCount()
	for _, route := range []struct{ method, path string }{{"PUT", path + "/browser-site"}, {"POST", path + "/check-site"}} {
		want(t, ts.req(route.method, route.path, change, bearer(agent)), 403, "forbidden")
		want(t, ts.req(route.method, route.path, change, noHeader(CSRFHeader)), 403, "csrf")
	}
	bad := change
	bad.DeviceIDs = []string{}
	want(t, ts.req("PUT", path+"/browser-site", bad), 409, "browser_site_changed")
	bad = change
	bad.TargetHost = ts.st.Settings().DeviceCIDR.Addr().String()
	want(t, ts.req("PUT", path+"/browser-site", bad), 400, "invalid")
	want(t, ts.req("POST", path+"/check-site", change), 400, "bad_request")
	if requests.Load() != 0 || ts.syncCount() != start {
		t.Fatal("invalid review changed state or probed the site")
	}
	response := ts.req("PUT", path+"/browser-site", change)
	want(t, response, 200, "")
	updated := body[serviceView](t, response)
	if updated.TargetPort != port || updated.ID != sv.ID || updated.VirtualIP != sv.VirtualIP || updated.Kind != sv.Kind ||
		updated.Name != sv.Name || updated.ApprovalKey == change.ApprovalKey || !slices.Equal(ts.st.Grants(), grants) ||
		ts.syncCount() != start+1 || requests.Load() != 1 {
		t.Fatal("expected one checked publication preserving identity and grants")
	}
	select {
	case <-old.Revoked:
	default:
		t.Fatal("old target retained a live viewer")
	}
	renewed, err := ts.st.OpenBrowserSiteGrant(d.ID, sv.ID, token, devicecatalog.DynamicWindows)
	expected, _ := updated.Service.BrowserURL(ts.st.Settings())
	if err != nil || renewed.Kind != store.KindDynamicBrowser || renewed.Start != expected || renewed.Revoked == old.Revoked {
		t.Fatal("did not open new site with original grant")
	}
	want(t, ts.req("PUT", path+"/browser-site", change), 409, "browser_site_changed")
	stale := map[string]string{"approval_key": change.ApprovalKey}
	review := map[string]string{"approval_key": updated.ApprovalKey}
	want(t, ts.req("POST", path+"/check-site", stale), 409, "browser_site_changed")
	check := ts.req("POST", path+"/check-site", review)
	want(t, check, 200, "")
	if strings.TrimSpace(check.Body.String()) != `{"ok":true}` || requests.Load() != 2 || ts.syncCount() != start+1 {
		t.Fatal("check changed state or revealed page data")
	}
	grant := "/api/grants/" + d.ID + "/" + sv.ID
	want(t, ts.req("DELETE", grant, nil), 204, "")
	want(t, ts.req("PUT", grant, stale), 409, "browser_site_changed")
	want(t, ts.req("PUT", grant, nil), 409, "browser_site_changed")
	want(t, ts.req("PUT", grant, review), 204, "")
}

func TestBrowserSiteGrantsChangedWhileChecking(t *testing.T) {
	ts, d, catalog := catalogFixture(t)
	sv := addWindow(t, ts, d.ID, catalog, 8123, store.KindBrowser)
	ts.login()
	port := landingFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if err := ts.st.RemoveGrant(d.ID, sv.ID); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>new site</html>"))
	})
	change := store.BrowserSiteChange{TargetHost: "127.0.0.1", TargetPort: port, ApprovalKey: sv.ApprovalKey(), DeviceIDs: []string{d.ID}}
	want(t, ts.req("PUT", "/api/services/"+sv.ID+"/browser-site", change), 409, "browser_site_changed")
	got, err := ts.st.Service(sv.ID)
	if err != nil || got.TargetPort != sv.TargetPort || len(ts.st.Grants()) != 0 {
		t.Fatal("overwrote concurrent review")
	}
}

func TestBrowserSiteRejectRedirectAndKeepOld(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, withAudit(&events))
	ts.login()
	sv, err := ts.st.AddService(store.Service{Kind: store.KindBrowser, Name: "home", TargetHost: "127.0.0.1", TargetPort: 8123, Port: 80, Proto: store.TCP})
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	port := landingFixture(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "https://127.0.0.1/private-redirect", http.StatusMovedPermanently)
	})
	change := store.BrowserSiteChange{TargetHost: "127.0.0.1", TargetPort: port, ApprovalKey: sv.ApprovalKey(), DeviceIDs: []string{}}
	path := "/api/services/" + sv.ID + "/browser-site"
	start := ts.syncCount()
	w := ts.req("PUT", path, change)
	want(t, w, 422, "browser_site_redirect")
	if hits.Load() != 1 || strings.Contains(w.Body.String()+ts.logs.String(), "private-redirect") || ts.syncCount() != start {
		t.Fatal("redirect leaked or committed")
	}
	if e := events[len(events)-1]; e.Action != audit.ActionServiceUpdate || e.Outcome != audit.OutcomeDenied || e.ServiceID != sv.ID {
		t.Fatal("missing denied update audit")
	}
	if len(ts.srv.checkSlots) != 0 {
		t.Fatal("slot leaked")
	}
	ts.srv.checkSlots = make(chan struct{})
	want(t, ts.req("PUT", path, change), 429, "browser_site_busy")
	got, err := ts.st.Service(sv.ID)
	if err != nil || got.TargetPort != 8123 || hits.Load() != 1 {
		t.Fatal("failed update changed the target or checked twice")
	}
}

func TestBrowserSiteCheckOnCreate(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	var valid atomic.Bool
	var hits atomic.Int32
	port := landingFixture(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !valid.Load() {
			http.Error(w, "private error", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>ok</html>"))
	})
	req := map[string]any{"name": "test", "target_host": "127.0.0.1", "target_port": port, "port": 80, "proto": "tcp", "check_web": true}
	want(t, ts.req("POST", "/api/services", req), 422, "browser_site_http")
	req["target_host"] = "example.invalid"
	want(t, ts.req("POST", "/api/services", req), 422, "web_check_unsupported")
	req["target_host"] = "127.0.0.1"
	valid.Store(true)
	want(t, ts.req("POST", "/api/services", req), 201, "")
	if hits.Load() != 2 {
		t.Fatal("ordinary site check count")
	}
	// Supply only the renderer availability check. The host fetch, store
	// mutation and session revalidation are real, with no visible browser.
	ts.srv.cfg.TLS = true
	req["kind"], req["name"], req["check_web"] = store.KindDynamicBrowser, "window", false
	create := func() *httptest.ResponseRecorder {
		payload, _ := json.Marshal(req)
		r := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7660/api/services", bytes.NewReader(payload))
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: ts.cookie})
		w := httptest.NewRecorder()
		ts.srv.publishService(w, r, func() bool { return true })
		return w
	}
	valid.Store(false)
	want(t, create(), 422, "browser_site_http")
	if len(ts.st.Services()) != 1 {
		t.Fatal("invalid window published")
	}
	valid.Store(true)
	want(t, create(), 201, "")
	req["name"] = "duplicate"
	want(t, create(), 409, "browser_site_duplicate")
	if len(ts.st.Services()) != 2 || hits.Load() != 5 {
		t.Fatal("incorrect browser publication count")
	}
}

func TestDashboardPublishFromConsole(t *testing.T) {
	ts, d, token := catalogFixture(t)
	defer ts.srv.Close()
	ts.login()
	ts.srv.cfg.TLS = true
	port := landingFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>status</html>"))
	})
	payload, err := json.Marshal(map[string]any{
		"name": "Stats", "kind": store.KindDashboard, "target_host": "127.0.0.1",
		"target_port": port, "proto": "tcp", "port": 80, "device_ids": []string{d.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	publish := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7660/api/services", bytes.NewReader(payload))
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: ts.cookie})
		w := httptest.NewRecorder()
		ts.srv.publishService(w, r, func() bool { return true })
		return w
	}
	dynamic := func(r *http.Request) {
		r.Header.Set(devicecatalog.BrowserHeader, "1")
		r.Header.Set(devicecatalog.DynamicHeader, "1")
	}
	board := func(r *http.Request) { r.Header.Set(devicecatalog.DashboardHeader, "1") }
	want(t, catalogReq(ts, d.ID, token, dynamic), 200, "")
	want(t, publish(), 409, "dashboard_required")
	if len(ts.st.Services()) != 0 || len(ts.st.Grants()) != 0 {
		t.Fatal("incompatible client received a grant")
	}
	want(t, catalogReq(ts, d.ID, token, dynamic, board), 200, "")
	want(t, publish(), 201, "")
	reply := body[devicecatalog.Reply](t, catalogReq(ts, d.ID, token, dynamic, board))
	if len(reply.Services) != 1 || !reply.Services[0].Browser || !reply.Services[0].Dashboard {
		t.Fatal("published dashboard missing from compatible client")
	}
	legacy := body[devicecatalog.Reply](t, catalogReq(ts, d.ID, token, dynamic))
	if len(legacy.Services) != 0 || len(ts.st.Grants()) != 1 {
		t.Fatal("downgrade must hide a dashboard without deleting its grant")
	}
}

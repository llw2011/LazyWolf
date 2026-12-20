package console

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"image/png"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/clientconf"
	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

const testEndpoint = "vpn.example.com:51888"

// claimTS is a logged-in console with the endpoint set and one pending
// device.
func claimTS(t *testing.T, mods ...func(*Config)) (*tsrv, store.Device) {
	t.Helper()
	ts := newTS(t, true, mods...)
	ts.login()
	ts.st.SetClock(ts.clk.now)
	set := ts.st.Settings()
	set.Endpoint = testEndpoint
	want(t, ts.req("PUT", "/api/settings", set), 200, "")
	d := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "laptop-1"})).Device
	return ts, d
}

func (ts *tsrv) openClaim(devID, kind string) createdClaim {
	ts.t.Helper()
	w := ts.req("POST", "/api/devices/"+devID+"/claims", map[string]string{"kind": kind})
	want(ts.t, w, 201, "")
	return body[createdClaim](ts.t, w)
}

// claimReq is what a browser sends from the claim page: no session, a
// form post, Origin "null" (Referrer-Policy no-referrer) and
// Sec-Fetch-Site same-origin. It arrives over TLS from another machine
// (plain HTTP from another machine is refused, see TestClaimPlainHTTP).
func (ts *tsrv) claimReq(method, path, form string, mods ...func(*http.Request)) *httptest.ResponseRecorder {
	ts.t.Helper()
	r := httptest.NewRequest(method, "https://127.0.0.1:7660"+path, strings.NewReader(form))
	r.RemoteAddr = "192.0.2.10:50000"
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "null")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for _, m := range mods {
		m(r)
	}
	w := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(w, r)
	return w
}

func noHeader(k string) func(*http.Request) { return func(r *http.Request) { r.Header.Del(k) } }

// scanDir fails if any file under dir contains one of the needles.
func scanDir(t *testing.T, dir string, needles ...[]byte) {
	t.Helper()
	n := 0
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		for _, x := range needles {
			if bytes.Contains(b, x) {
				t.Errorf("%s contains the device private key", p)
			}
		}
		return nil
	})
	if err != nil || n == 0 {
		t.Fatalf("scan %s: %v (%d files)", dir, err, n)
	}
}

func checkConf(t *testing.T, ts *tsrv, d store.Device, text []byte) (priv keys.PrivateKey) {
	t.Helper()
	c, err := clientconf.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	set := ts.st.Settings()
	srv := store.ServerIP(set.DeviceCIDR)
	if c.Address != d.TunnelIP || d.TunnelIP.Bits() != 32 || c.DNS != srv || c.MTU != set.MTU ||
		c.Endpoint != testEndpoint || c.PersistentKeepalive != 25 || c.PeerPublicKey != ts.st.ServerPublicKey() {
		t.Fatalf("config fields wrong: address %v dns %v mtu %d endpoint %s keepalive %d", c.Address, c.DNS, c.MTU, c.Endpoint, c.PersistentKeepalive)
	}
	if len(c.AllowedIPs) != 2 || c.AllowedIPs[0] != netip.PrefixFrom(srv, 32) || c.AllowedIPs[1] != set.ServiceCIDR.Masked() {
		t.Fatalf("AllowedIPs %v: want only %v/32 and %v", c.AllowedIPs, srv, set.ServiceCIDR)
	}
	psk, err := ts.st.DevicePSK(d.ID)
	if err != nil || psk != c.PresharedKey {
		t.Fatalf("PSK does not match the stored one (%v)", err)
	}
	got, err := ts.st.Device(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := c.PrivateKey.PublicKey()
	if err != nil || got.Status != store.StatusActive || got.PublicKey != pub.String() {
		t.Fatalf("device not active with the delivered key: %s (%v)", got.Status, err)
	}
	priv = c.PrivateKey
	b64 := priv.AppendBase64(nil)
	scanDir(t, ts.dir, priv[:], b64)
	if strings.Contains(ts.logs.String(), string(b64)) {
		t.Error("device private key logged")
	}
	return priv
}

func TestClaimAPI(t *testing.T) {
	ts, d := claimTS(t)
	want(t, ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "usb"}), 400, "invalid")
	want(t, ts.req("POST", "/api/devices/dev_nope/claims", map[string]string{"kind": "link"}), 404, "not_found")

	c := ts.openClaim(d.ID, "link")
	tok := strings.TrimPrefix(c.Path, claimPrefix)
	if c.Status != "open" || c.Kind != "link" || c.DeviceName != "laptop-1" || !validTokenFormat(tok) {
		t.Fatalf("created %+v", c.claimView)
	}
	if !c.ExpiresAt.Equal(ts.clk.now().Add(15 * time.Minute)) {
		t.Fatalf("expires %v, want 15 min", c.ExpiresAt)
	}
	if len(c.URLs) != 2 || c.URLs[0] != "http://127.0.0.1:7660"+c.Path || !strings.Contains(c.Note, "-allow-lan") {
		t.Fatalf("urls %v note %q", c.URLs, c.Note)
	}
	list := ts.req("GET", "/api/claims", nil)
	want(t, list, 200, "")
	if strings.Contains(list.Body.String(), tok) || strings.Contains(list.Body.String(), store.HashClaimToken(tok)) ||
		strings.Contains(list.Body.String(), "path") {
		t.Fatalf("listing shows the token: %s", list.Body)
	}
	if cs := body[[]claimView](t, list); len(cs) != 1 || cs[0].Status != "open" {
		t.Fatalf("list %+v", cs)
	}

	// A new claim supersedes the open one.
	c2 := ts.openClaim(d.ID, "qr")
	if c2.Path != "" || c2.URLs != nil {
		t.Fatalf("QR claim has a link: %+v", c2)
	}
	cs := body[[]claimView](t, ts.req("GET", "/api/claims", nil))
	if len(cs) != 2 || cs[0].ID != c2.ID || cs[0].Status != "open" || cs[1].Status != "revoked" {
		t.Fatalf("after supersede %+v", cs)
	}
	want(t, ts.claimReq("GET", c.Path, ""), 404, "")

	w := ts.req("DELETE", "/api/claims/"+c2.ID, nil)
	want(t, w, 200, "")
	if body[claimView](t, w).Status != "revoked" {
		t.Fatal(w.Body)
	}
	want(t, ts.req("POST", "/api/claims/"+c2.ID+"/deliver", nil), 410, "claim_closed")
	want(t, ts.req("DELETE", "/api/claims/clm_nope", nil), 404, "not_found")

	// Revoking the device closes its claims; no claims for a non-pending device.
	c3 := ts.openClaim(d.ID, "link")
	want(t, ts.req("POST", "/api/devices/"+d.ID+"/revoke", nil), 200, "")
	if got, _ := ts.st.Claim(c3.ID); got.Status(ts.clk.now()) != store.ClaimRevoked {
		t.Fatalf("claim of revoked device is %s", got.Status(ts.clk.now()))
	}
	want(t, ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "link"}), 400, "invalid")
	if strings.Contains(ts.logs.String(), tok) {
		t.Fatal("token logged")
	}
}

func TestClaimNeedsEndpointAndRunningSettings(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	ts.st.SetClock(ts.clk.now)
	d := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "p"})).Device
	want(t, ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "link"}), 400, "invalid")

	set := ts.st.Settings()
	set.Endpoint = testEndpoint
	set.ClaimTTLMinutes = 5
	w := ts.req("PUT", "/api/settings", set)
	if v := body[settingsView](t, w); len(v.PendingRestart) != 0 || v.Running.Endpoint != testEndpoint || v.Running.ClaimTTLMinutes != 5 {
		t.Fatalf("endpoint/TTL should apply at once: %+v", v)
	}
	c := ts.openClaim(d.ID, "qr")
	if !c.ExpiresAt.Equal(ts.clk.now().Add(5 * time.Minute)) {
		t.Fatalf("TTL not applied: %v", c.ExpiresAt)
	}

	set.ListenPort++
	want(t, ts.req("PUT", "/api/settings", set), 200, "")
	want(t, ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "link"}), 409, "restart_pending")
	want(t, ts.req("POST", "/api/claims/"+c.ID+"/deliver", nil), 409, "restart_pending")
	ts.rt.mu.Lock()
	ts.rt.running = ts.st.Settings()
	ts.rt.mu.Unlock()
	want(t, ts.req("POST", "/api/claims/"+c.ID+"/deliver", nil), 200, "")
}

func TestClaimLink(t *testing.T) {
	ts, d := claimTS(t)
	c := ts.openClaim(d.ID, "link")

	// GET and HEAD have no side effect.
	for _, m := range []string{"GET", "HEAD", "GET"} {
		w := ts.claimReq(m, c.Path, "")
		want(t, w, 200, "")
		h := w.Result().Header
		if h.Get("Content-Security-Policy") != claimPageCSP || h.Get("Referrer-Policy") != "no-referrer" ||
			h.Get("Cache-Control") != "no-store" || h.Get("Set-Cookie") != "" {
			t.Fatalf("claim page headers %v", h)
		}
		if m == "GET" && (!strings.Contains(w.Body.String(), "laptop-1") || !strings.Contains(w.Body.String(), `method="post"`) ||
			strings.Contains(w.Body.String(), "<script")) {
			t.Fatalf("page %s", w.Body)
		}
	}
	if got, _ := ts.st.Claim(c.ID); got.Status(ts.clk.now()) != store.ClaimOpen {
		t.Fatal("GET consumed the claim")
	}

	// Requests that are not this page's own form post consume nothing.
	for name, bad := range map[string][]func(*http.Request){
		"no confirm":        {func(r *http.Request) { r.Body = http.NoBody; r.ContentLength = 0 }},
		"json":              {header("Content-Type", "application/json")},
		"cross-site":        {header("Sec-Fetch-Site", "cross-site")},
		"same-site":         {header("Sec-Fetch-Site", "same-site")},
		"other origin":      {header("Origin", "http://evil.example")},
		"null, no sec-mode": {noHeader("Sec-Fetch-Site")},
	} {
		w := ts.claimReq("POST", c.Path, "confirm=1", bad...)
		want(t, w, 403, "")
		if w.Header().Get("Content-Disposition") != "" {
			t.Fatalf("%s: delivered", name)
		}
	}
	want(t, ts.claimReq("PUT", c.Path, "confirm=1"), 405, "")
	if got, _ := ts.st.Claim(c.ID); got.Status(ts.clk.now()) != store.ClaimOpen {
		t.Fatal("refused POST consumed the claim")
	}

	// A plain same-origin form post (old browser: no Sec-Fetch-*) works too;
	// here the modern variant.
	w := ts.claimReq("POST", c.Path, "confirm=1")
	want(t, w, 200, "")
	h := w.Result().Header
	if h.Get("Content-Disposition") != `attachment; filename=lw-laptop-1.conf` || h.Get("Cache-Control") != "no-store" ||
		h.Get("Content-Type") != confMediaType || h.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("download headers %v", h)
	}
	checkConf(t, ts, d, w.Body.Bytes())
	got, _ := ts.st.Claim(c.ID)
	if got.Status(ts.clk.now()) != store.ClaimUsed || got.UsedFrom != "192.0.2.10" {
		t.Fatalf("claim after use: %+v", got)
	}

	// Used, expired, revoked and unknown tokens look the same to the client.
	used := ts.claimReq("GET", c.Path, "")
	usedPost := ts.claimReq("POST", c.Path, "confirm=1")

	d2 := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "b"})).Device
	cExp := ts.openClaim(d2.ID, "link")
	d3 := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "c"})).Device
	cRev := ts.openClaim(d3.ID, "link")
	want(t, ts.req("DELETE", "/api/claims/"+cRev.ID, nil), 200, "")
	revoked := ts.claimReq("GET", cRev.Path, "")
	ts.clk.add(16 * time.Minute)
	expired := ts.claimReq("GET", cExp.Path, "")
	expiredPost := ts.claimReq("POST", cExp.Path, "confirm=1")
	unknownTok, _ := newToken()
	unknown := ts.claimReq("GET", claimPrefix+unknownTok, "")
	unknownPost := ts.claimReq("POST", claimPrefix+unknownTok, "confirm=1")
	malformed := ts.claimReq("GET", claimPrefix+"abc", "")
	for name, x := range map[string]*httptest.ResponseRecorder{"used post": usedPost, "revoked": revoked, "expired": expired,
		"expired post": expiredPost, "unknown": unknown, "unknown post": unknownPost, "malformed": malformed} {
		if x.Code != 404 || used.Code != 404 || x.Body.String() != used.Body.String() || !sameHeaders(x.Header(), used.Header()) {
			t.Fatalf("%s differs from used: %d %v %s", name, x.Code, x.Header(), x.Body)
		}
	}
	logs := ts.logs.String()
	for _, s := range []string{"already used", "expired", "revoked", "unknown token", "malformed token"} {
		if !strings.Contains(logs, s) {
			t.Errorf("log lacks %q:\n%s", s, logs)
		}
	}
	for _, tk := range []string{c.Path[len(claimPrefix):], cExp.Path[len(claimPrefix):], cRev.Path[len(claimPrefix):], unknownTok} {
		if strings.Contains(logs, tk) {
			t.Fatal("token logged")
		}
	}
}

func sameHeaders(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if strings.Join(a[k], ",") != strings.Join(b[k], ",") {
			return false
		}
	}
	return true
}

func TestClaimLinkConcurrent(t *testing.T) {
	ts, d := claimTS(t, func(c *Config) {
		c.Claim = ClaimLimits{Requests: 5, Window: time.Minute, Failures: 5, Lockout: time.Minute}
	})
	c := ts.openClaim(d.ID, "link")
	const n = 50
	codes := make([]int, n)
	bodies := make([][]byte, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			w := ts.claimReq("POST", c.Path, "confirm=1", from(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}).String()))
			codes[i], bodies[i] = w.Code, w.Body.Bytes()
		}()
	}
	close(start)
	wg.Wait()
	ok, gone := 0, 0
	for i, code := range codes {
		switch code {
		case 200:
			ok++
			checkConf(t, ts, d, bodies[i])
		case 404:
			gone++
		default:
			t.Errorf("status %d", code)
		}
	}
	if ok != 1 || gone != n-1 {
		t.Fatalf("%d delivered, %d refused; want exactly 1 delivery", ok, gone)
	}
}

func TestClaimRateLimit(t *testing.T) {
	ts, d := claimTS(t, func(c *Config) {
		c.Claim = ClaimLimits{Requests: 30, Window: time.Minute, Failures: 3, Lockout: 10 * time.Minute}
	})
	c := ts.openClaim(d.ID, "link")
	bad, _ := newToken()
	for range 3 {
		want(t, ts.claimReq("GET", claimPrefix+bad, ""), 404, "")
	}
	// Locked out: even the right token is refused from this address.
	w := ts.claimReq("GET", c.Path, "")
	want(t, w, 429, "")
	if w.Header().Get("Retry-After") == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Header())
	}
	want(t, ts.claimReq("GET", c.Path, "", from("192.0.2.99")), 200, "")
	ts.clk.add(10 * time.Minute)
	want(t, ts.claimReq("GET", c.Path, ""), 200, "")

	// Request budget per window.
	l := newClaimLimiter(ClaimLimits{Requests: 3, Window: time.Minute, Failures: 10, Lockout: time.Minute})
	now := time.Now()
	for i := range 3 {
		if !l.allow("a", now) {
			t.Fatalf("request %d refused", i)
		}
	}
	if l.allow("a", now) || !l.allow("b", now) || !l.allow("a", now.Add(time.Minute)) {
		t.Fatal("window not enforced")
	}
}

func TestClaimLimiterCap(t *testing.T) {
	l := newClaimLimiter(DefaultClaimLimits)
	now := time.Now()
	for i := range maxTrackedIPs {
		l.allow(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(), now)
	}
	if l.allow("192.0.2.1", now) {
		t.Fatal("full table admitted a new address")
	}
	if !l.allow("192.0.2.1", now.Add(DefaultClaimLimits.Lockout)) {
		t.Fatal("stale entries not pruned")
	}
}

func TestClaimQR(t *testing.T) {
	ts, d := claimTS(t)
	c := ts.openClaim(d.ID, "qr")
	// A QR claim cannot be used as a link, even with its ID.
	want(t, ts.claimReq("GET", claimPrefix+c.ID, ""), 404, "")
	w := ts.req("POST", "/api/claims/"+c.ID+"/deliver", nil)
	want(t, w, 200, "")
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Header())
	}
	type delivered struct {
		Claim    claimView `json:"claim"`
		Filename string    `json:"filename"`
		Config   string    `json:"config"`
		QR       struct {
			Available bool   `json:"available"`
			Message   string `json:"message"`
		} `json:"qr"`
	}
	out := body[delivered](t, w)
	if out.Claim.Status != "used" || out.Filename != "lw-laptop-1.conf" || !out.QR.Available || out.QR.Message != "" {
		t.Fatalf("%+v %+v", out.Claim, out.QR)
	}
	checkConf(t, ts, d, []byte(out.Config))
	raw := body[map[string]any](t, w)["qr_png_base64"].(string)
	pngb, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := png.Decode(bytes.NewReader(pngb)); err != nil {
		t.Fatalf("QR is not a PNG: %v", err)
	}
	want(t, ts.req("POST", "/api/claims/"+c.ID+"/deliver", nil), 410, "claim_closed")
	want(t, ts.req("POST", "/api/claims/clm_nope/deliver", nil), 404, "not_found")
	ts.cookie = ""
	want(t, ts.req("POST", "/api/claims/"+c.ID+"/deliver", nil), 401, "unauthenticated")
}

type fakeQR struct{ got []byte }

func (f *fakeQR) EncodePNG(text []byte) ([]byte, error) {
	f.got = append([]byte(nil), text...)
	return []byte("\x89PNG fake"), nil
}

func TestClaimQREncoderHook(t *testing.T) {
	qr := &fakeQR{}
	ts, d := claimTS(t, func(c *Config) { c.QR = qr })
	c := ts.openClaim(d.ID, "qr")
	w := ts.req("POST", "/api/claims/"+c.ID+"/deliver", nil)
	want(t, w, 200, "")
	out := body[map[string]any](t, w)
	if out["qr_png_base64"] != base64.StdEncoding.EncodeToString([]byte("\x89PNG fake")) || out["config"] != string(qr.got) {
		t.Fatalf("encoder output not passed through: %v", out["qr"])
	}
}

type failQR struct{}

func (failQR) EncodePNG([]byte) ([]byte, error) { return nil, ErrQRTooLarge }

// When the QR cannot be drawn the config text is still delivered.
func TestClaimQRFallback(t *testing.T) {
	ts, d := claimTS(t, func(c *Config) { c.QR = failQR{} })
	c := ts.openClaim(d.ID, "qr")
	w := ts.req("POST", "/api/claims/"+c.ID+"/deliver", nil)
	want(t, w, 200, "")
	out := body[map[string]any](t, w)
	qr := out["qr"].(map[string]any)
	if qr["available"] != false || qr["message"] != ErrQRTooLarge.Error() || out["qr_png_base64"] != nil {
		t.Fatalf("qr %v", qr)
	}
	checkConf(t, ts, d, []byte(out["config"].(string)))
}

// Under -insecure-http (no TLS) a config is handed out only to a client
// on this PC; another machine gets a fixed refusal, the claim stays open
// and the log says why.
func TestClaimPlainHTTP(t *testing.T) {
	ts, d := claimTS(t)
	c := ts.openClaim(d.ID, "link")
	plain := func(ip string) func(*http.Request) {
		return func(r *http.Request) { r.TLS = nil; r.RemoteAddr = ip + ":50000" }
	}
	open := func(id string) {
		t.Helper()
		for _, v := range body[[]claimView](t, ts.req("GET", "/api/claims", nil)) {
			if v.ID == id && v.Status != "open" {
				t.Fatalf("claim %s is %s after a refused delivery", id, v.Status)
			}
		}
	}
	for _, ip := range []string{"192.168.1.20", "10.0.0.7", "fe80::1", "::ffff:192.168.1.20"} {
		for _, m := range []string{"GET", "POST"} {
			w := ts.claimReq(m, c.Path, "confirm=1", plain(ip))
			want(t, w, 403, "")
			if !strings.Contains(w.Body.String(), "明文 HTTP") {
				t.Fatalf("%s %s: %s", m, ip, w.Body)
			}
		}
	}
	// The same answer for an unknown token.
	bad := ts.claimReq("POST", claimPrefix+strings.Repeat("A", len(c.Path)-len(claimPrefix)), "confirm=1", plain("192.168.1.20"))
	want(t, bad, 403, "")
	open(c.ID)
	logs := ts.logs.String()
	if !strings.Contains(logs, "claim "+c.ID+" over plain HTTP from another machine") || !strings.Contains(logs, "unknown token over plain HTTP") {
		t.Fatalf("logs:\n%s", logs)
	}
	// On this PC plain HTTP is fine.
	w := ts.claimReq("POST", c.Path, "confirm=1", plain("127.0.0.1"))
	want(t, w, 200, "")
	checkConf(t, ts, d, w.Body.Bytes())

	// QR delivery through the admin API: the same rule.
	d2 := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "phone-1"})).Device
	q := ts.openClaim(d2.ID, "qr")
	lan := func(r *http.Request) { r.RemoteAddr = "192.168.1.20:50000" }
	want(t, ts.req("POST", "/api/claims/"+q.ID+"/deliver", nil, lan), 403, "insecure_transport")
	open(q.ID)
	if !strings.Contains(ts.logs.String(), "QR claim "+q.ID+" refused: requested over plain HTTP from 192.168.1.20") {
		t.Fatalf("logs:\n%s", ts.logs)
	}
	// Over TLS another machine may fetch it.
	tlsLAN := func(r *http.Request) {
		lan(r)
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Origin", "https://127.0.0.1:7660")
	}
	want(t, ts.req("POST", "/api/claims/"+q.ID+"/deliver", nil, tlsLAN), 200, "")
}

func TestGoQR(t *testing.T) {
	ts, d := claimTS(t)
	set := ts.st.Settings()
	set.Endpoint = strings.Repeat(strings.Repeat("a", 62)+".", 5)[:253] + ":65535"
	want(t, ts.req("PUT", "/api/settings", set), 200, "")
	long := body[map[string]any](t, ts.req("POST", "/api/claims/"+ts.openClaim(d.ID, "qr").ID+"/deliver", nil))["config"].(string)
	short := "[Interface]\nPrivateKey = " + strings.Repeat("A", 43) + "=\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1\nMTU = 1280\n\n[Peer]\nPublicKey = " +
		strings.Repeat("B", 43) + "=\nPresharedKey = " + strings.Repeat("C", 43) + "=\nEndpoint = vpn.example.com:51888\nAllowedIPs = 10.66.0.1/32, 10.67.0.0/16\nPersistentKeepalive = 25\n"
	for name, text := range map[string]string{"short": short, "longest endpoint": long} {
		q, err := qrcode.New(text, qrcode.Medium)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s config: %d bytes, QR version %d at Medium", name, len(text), q.VersionNumber)
		if q.VersionNumber > MaxQRVersion {
			t.Errorf("%s config needs version %d", name, q.VersionNumber)
		}
		b, err := DefaultQR.EncodePNG([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		img, err := png.Decode(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if px := img.Bounds().Dx(); px != (17+4*q.VersionNumber+8)*6 {
			t.Errorf("%s: %d px wide", name, px)
		}
	}
	if _, err := DefaultQR.EncodePNG([]byte(strings.Repeat("x", 900))); err != ErrQRTooLarge {
		t.Fatalf("900 bytes: %v", err)
	}
	if _, err := DefaultQR.EncodePNG(nil); err == nil {
		t.Fatal("empty content encoded")
	}
}

func TestClaimURLsTLS(t *testing.T) {
	ts, d := claimTS(t, func(c *Config) {
		c.TLS = true
		c.Hosts = append(c.Hosts, "192.168.1.5:7660", "[fe80::1]:7660", "wolf.lan:7660")
	})
	c := ts.openClaim(d.ID, "link")
	if len(c.URLs) != 2 || c.URLs[0] != "https://192.168.1.5:7660"+c.Path || c.URLs[1] != "https://wolf.lan:7660"+c.Path ||
		!strings.Contains(c.Note, "fingerprint") {
		t.Fatalf("urls %v note %q", c.URLs, c.Note)
	}
}

// When a reverse-proxy host uses a different port from the console
// listen port, only that public URL is issued; listen-port links (and
// the self-signed certificate note) are left out.
func TestClaimURLsPrefersPublicPort(t *testing.T) {
	listenPin := strings.Repeat("ab", 32)
	publicPin := strings.Repeat("cd", 32)
	var lookedUp []string
	ts, d := claimTS(t, func(c *Config) {
		c.TLS = true
		c.TLSInfo = &TLSInfo{CertSHA256: "95:AD:3B", SPKISHA256: listenPin}
		c.Hosts = append(c.Hosts, "192.168.1.5:7660", "wolf.lan:7660", "example.com:8443")
		c.CertForURL = func(hostport string) (*TLSInfo, error) {
			lookedUp = append(lookedUp, hostport)
			if hostport != "example.com:8443" {
				t.Fatalf("unexpected host %s", hostport)
			}
			return &TLSInfo{CertSHA256: "AA:BB", SPKISHA256: publicPin}, nil
		}
	})
	c := ts.openClaim(d.ID, "link")
	if len(c.URLs) != 1 || c.URLs[0] != "https://example.com:8443"+c.Path || c.Note != "" {
		t.Fatalf("urls %v note %q", c.URLs, c.Note)
	}
	if c.TLS == nil || c.TLS.SPKISHA256 != publicPin {
		t.Fatalf("tls %+v, want public pin", c.TLS)
	}
	if len(c.QRs) != 1 || c.QRs[0].URL != c.URLs[0] || c.QRs[0].Loopback {
		t.Fatalf("qrs %+v", c.QRs)
	}
	parsed, err := claimuri.Parse(c.QRs[0].URI)
	if err != nil || parsed.URL != c.URLs[0] || parsed.SPKI != publicPin {
		t.Fatalf("uri pin %+v %v, want %s", parsed, err, publicPin)
	}
	if len(lookedUp) != 1 {
		t.Fatalf("CertForURL calls %v", lookedUp)
	}
}

// A reverse-proxy claim URL must not reuse the listen-port pin when
// the public certificate cannot be read (that mismatch is rejected
// by the phone as error_pin).
func TestClaimPublicPinNotListenPin(t *testing.T) {
	listenPin := strings.Repeat("ab", 32)
	ts, d := claimTS(t, func(c *Config) {
		c.TLS = true
		c.TLSInfo = &TLSInfo{CertSHA256: "95:AD:3B", SPKISHA256: listenPin}
		c.Hosts = append(c.Hosts, "192.168.1.5:7660", "example.com:8443")
		c.CertForURL = func(string) (*TLSInfo, error) { return nil, errors.New("unreachable") }
	})
	c := ts.openClaim(d.ID, "link")
	if len(c.URLs) != 1 || !strings.HasPrefix(c.URLs[0], "https://example.com:8443/claim/") {
		t.Fatalf("urls %v", c.URLs)
	}
	if len(c.QRs) != 0 {
		t.Fatalf("issued invite with unknown public pin: %+v", c.QRs)
	}
	if c.TLS != nil {
		t.Fatalf("claim TLS reused listen pin: %+v", c.TLS)
	}
	if !strings.Contains(c.Note, "could not read the certificate at the public claim address") {
		t.Fatalf("note %q", c.Note)
	}
}

// Over HTTPS a link claim carries, per link, the lazywolf:// claim URI
// (link + pin) and its QR code; loopback links are flagged; plain HTTP or
// an unknown pin gives none, and the claim list never shows them.
func TestClaimLinkQR(t *testing.T) {
	info := &TLSInfo{CertSHA256: "95:AD:3B", SPKISHA256: strings.Repeat("ab", 32)}
	ts, d := claimTS(t, func(c *Config) {
		c.TLS, c.TLSInfo = true, info
		c.Hosts = append(c.Hosts, "192.168.1.5:7660", "wolf.lan:7660", "[fd00::5]:7660")
	})
	c := ts.openClaim(d.ID, "link")
	// The IPv6 link stays (a browser can open it) but gets no claim URI:
	// claimuri accepts IPv4 and ASCII host names only.
	if len(c.QRs) != 2 || len(c.URLs) != 3 || !strings.HasPrefix(c.URLs[2], "https://[fd00::5]:7660/claim/") {
		t.Fatalf("qrs %+v urls %v", c.QRs, c.URLs)
	}
	for i, q := range c.QRs {
		p, err := claimuri.Parse(q.URI)
		if err != nil || q.URL != c.URLs[i] || p.URL != c.URLs[i] || p.SPKI != info.SPKISHA256 || q.Loopback {
			t.Fatalf("qr %d: %+v parsed %+v %v", i, q, p, err)
		}
		// go-qrcode has no decoder: the PNG must be exactly the code of
		// the URI at DefaultQR settings.
		ref, err := qrcode.New(q.URI, qrcode.Medium)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := ref.PNG(-6)
		if !bytes.Equal(q.PNG, want) {
			t.Fatalf("qr %d: PNG is not the code of its URI", i)
		}
		if _, err := png.Decode(bytes.NewReader(q.PNG)); err != nil {
			t.Fatal(err)
		}
		t.Logf("claim URI %d bytes, QR version %d", len(q.URI), ref.VersionNumber)
	}
	list := ts.req("GET", "/api/claims", nil)
	if strings.Contains(list.Body.String(), "lazywolf://") || strings.Contains(list.Body.String(), "qrs") {
		t.Fatalf("listing shows the claim URI: %s", list.Body)
	}
	if q := ts.openClaim(d.ID, "qr"); q.QRs != nil {
		t.Fatalf("config QR claim has claim URIs: %+v", q.QRs)
	}

	// Console on this PC only: the QR is there but flagged.
	ts2, d2 := claimTS(t, func(c *Config) { c.TLS, c.TLSInfo = true, info })
	c2 := ts2.openClaim(d2.ID, "link")
	if len(c2.QRs) == 0 {
		t.Fatal("no QR for a loopback console")
	}
	for _, q := range c2.QRs {
		if !q.Loopback {
			t.Fatalf("loopback link not flagged: %s", q.URL)
		}
	}

	// A drawing failure keeps the URI text.
	ts3, d3 := claimTS(t, func(c *Config) { c.TLS, c.TLSInfo, c.QR = true, info, failQR{} })
	if c3 := ts3.openClaim(d3.ID, "link"); len(c3.QRs) == 0 || c3.QRs[0].PNG != nil || c3.QRs[0].URI == "" {
		t.Fatalf("failed QR: %+v", c3.QRs)
	}

	// No TLS, or TLS without a known pin: no claim URI.
	for name, mod := range map[string]func(*Config){
		"plain http": func(c *Config) { c.TLSInfo = info },
		"no pin":     func(c *Config) { c.TLS = true },
	} {
		ts4, d4 := claimTS(t, mod)
		if c4 := ts4.openClaim(d4.ID, "link"); c4.QRs != nil {
			t.Fatalf("%s: %+v", name, c4.QRs)
		}
	}
}

func TestSecureCookieUnderTLS(t *testing.T) {
	ts := newTS(t, true)
	r := httptest.NewRequest("POST", "https://127.0.0.1:7660/api/login", strings.NewReader(`{"password":"`+testPW+`"}`))
	if r.TLS == nil {
		t.Fatal("no TLS state")
	}
	r.RemoteAddr = "127.0.0.1:50000"
	r.Header.Set(CSRFHeader, "1")
	r.Header.Set("Origin", "https://127.0.0.1:7660")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(w, r)
	want(t, w, 200, "")
	cs := w.Result().Cookies()
	if len(cs) != 1 || !cs[0].Secure || !cs[0].HttpOnly || cs[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %+v", cs)
	}
	if w.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS set")
	}
	// An http:// origin is a different origin under TLS.
	r.Header.Set("Origin", "http://127.0.0.1:7660")
	w = httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(w, r)
	want(t, w, 403, "csrf")
}

// The device list flags active devices whose peer never completed a
// handshake (lost or never-imported config), read from the runtime on
// request.
func TestDeviceNeverHandshaked(t *testing.T) {
	ts, a := claimTS(t)
	add := func(name string) store.Device {
		return body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": name})).Device
	}
	activate := func(d store.Device) {
		want(t, ts.req("POST", "/api/claims/"+ts.openClaim(d.ID, "qr").ID+"/deliver", nil), 200, "")
	}
	b, c, e := add("b"), add("c"), add("e")
	activate(a)
	activate(b)
	activate(e) // active but not (yet) among the running peers
	hs := ts.clk.now().Add(-time.Minute)
	ts.rt.mu.Lock()
	ts.rt.status.Peers = []PeerStatus{{DeviceID: a.ID, LastHandshake: &hs, Endpoint: "192.168.210.190:40000"}, {DeviceID: b.ID}, {DeviceID: c.ID, Endpoint: "192.168.210.9:1"}}
	ts.rt.mu.Unlock()
	// Online state comes from the device's authenticated event stream, not
	// from the handshake age.
	ts.srv.streamOpened(a.ID)
	got := map[string]deviceView{}
	for _, v := range body[[]deviceView](t, ts.req("GET", "/api/devices", nil)) {
		got[v.Name] = v
	}
	if v := got["laptop-1"]; v.NeverHandshaked || v.LastHandshake == nil || !v.LastHandshake.Equal(hs) || v.Endpoint != "192.168.210.190:40000" || !v.Online {
		t.Errorf("a: %+v", v)
	}
	if v := got["b"]; !v.NeverHandshaked || v.LastHandshake != nil || v.Online {
		t.Errorf("b: %+v", v)
	}
	if v := got["c"]; v.Status != store.StatusPending || v.NeverHandshaked || v.Endpoint != "" || v.Online {
		t.Errorf("pending c: %+v", v)
	}
	if v := got["e"]; v.NeverHandshaked || v.Online {
		t.Errorf("e (no running peer): %+v", v)
	}
	raw := ts.req("GET", "/api/devices", nil).Body.String()
	if strings.Count(raw, `"never_handshaked":true`) != 1 || strings.Count(raw, `"endpoint":"192.168.210.190:40000"`) != 1 || strings.Contains(raw, "192.168.210.9") {
		t.Fatalf("json: %s", raw)
	}
	st := ts.req("GET", "/api/status", nil).Body.String()
	if !strings.Contains(st, `"endpoint":"192.168.210.190:40000"`) {
		t.Fatalf("status json: %s", st)
	}
	// Closing the stream is the offline event, even while a handshake
	// timestamp remains recorded.
	ts.srv.streamClosed(a.ID)
	old := ts.clk.now().Add(-peerOnlineWindow)
	ts.rt.mu.Lock()
	ts.rt.status.Peers = []PeerStatus{{DeviceID: a.ID, LastHandshake: &old, Endpoint: "192.168.210.190:40000"}}
	ts.rt.mu.Unlock()
	stale := map[string]deviceView{}
	for _, v := range body[[]deviceView](t, ts.req("GET", "/api/devices", nil)) {
		stale[v.Name] = v
	}
	if v := stale["laptop-1"]; v.Online || v.LastHandshake == nil || !v.LastHandshake.Equal(old) {
		t.Errorf("stale handshake should be offline: %+v", v)
	}
}

// The TLS pin and certificate fingerprint reach the signed-in admin with
// claim links and in /api/status, never without a session or TLS.
func TestTLSPinShownToAdmin(t *testing.T) {
	info := &TLSInfo{CertSHA256: "95:AD:3B", SPKISHA256: strings.Repeat("ab", 32), NotAfter: time.Date(2027, 11, 26, 0, 0, 0, 0, time.UTC)}
	ts, d := claimTS(t, func(c *Config) {
		c.TLS, c.TLSInfo = true, info
		c.Hosts = append(c.Hosts, "192.168.1.5:7660")
	})
	c := ts.openClaim(d.ID, "link")
	if c.TLS == nil || *c.TLS != *info || !strings.Contains(c.Note, "certificate SHA-256 fingerprint 95:AD:3B") ||
		!strings.Contains(c.Note, "-tls-spki-sha256 "+info.SPKISHA256) {
		t.Fatalf("claim tls %+v note %q", c.TLS, c.Note)
	}
	st := body[map[string]any](t, ts.req("GET", "/api/status", nil))
	tl, _ := st["tls"].(map[string]any)
	if tl["spki_sha256"] != info.SPKISHA256 || tl["cert_sha256"] != info.CertSHA256 {
		t.Fatalf("status tls %v", st["tls"])
	}
	ts.req("POST", "/api/logout", nil)
	ts.cookie = ""
	if w := ts.req("GET", "/api/status", nil); w.Code != 401 || strings.Contains(w.Body.String(), info.SPKISHA256) {
		t.Fatalf("unauthenticated status %d %s", w.Code, w.Body.String())
	}
	for _, p := range []string{"/", "/app.js", "/index.html"} {
		if w := ts.req("GET", p, nil); strings.Contains(w.Body.String(), info.SPKISHA256) {
			t.Fatalf("%s shows the pin without a session", p)
		}
	}

	// Without TLS (or with TLS but no info, as in tests) there is none.
	ts2, d2 := claimTS(t, func(c *Config) { c.TLSInfo = info })
	if c := ts2.openClaim(d2.ID, "link"); c.TLS != nil {
		t.Fatalf("plain console claim tls %+v", c.TLS)
	}
	if st := body[map[string]any](t, ts2.req("GET", "/api/status", nil)); st["tls"] != nil {
		t.Fatalf("plain console status tls %v", st["tls"])
	}
}

// The lookup or consume can observe quarantine after serveClaim's initial
// check. Exercise the shared branches without touching any live service.
func TestClaimQuarantineRaceRepliesWithoutFailureCount(t *testing.T) {
	ts := newTS(t, true)
	ip := "192.0.2.33"
	if !ts.srv.claimLim.allow(ip, ts.clk.now()) {
		t.Fatal("fixture not admitted")
	}
	for _, tc := range []struct {
		name string
		json bool
	}{{"lookup", false}, {"browser post", false}, {"client key post", true}} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			if !ts.srv.claimQuarantined(w, fmt.Errorf("wrapped: %w", store.ErrStateQuarantined), tc.json) {
				t.Fatal("not handled")
			}
			if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "404") {
				t.Fatalf("incorrect reply: %d %s", w.Code, w.Body.String())
			}
			if tc.json && !strings.Contains(w.Body.String(), "unavailable") {
				t.Fatal("missing client error code")
			}
			if ts.srv.claimLim.m[ip].fails != 0 {
				t.Fatal("quarantine counted as an invalid token")
			}
		})
	}
	w := httptest.NewRecorder()
	if ts.srv.claimQuarantined(w, store.ErrClaimUnknown, false) {
		t.Fatal("unknown token classified as quarantine")
	}
}

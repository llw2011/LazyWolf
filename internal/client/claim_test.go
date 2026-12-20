package client

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/secret"
	"lazywolf/internal/tlspin"
)

// claimRig is a TLS server speaking the console's server-key link-claim
// contract (a .conf as application/octet-stream; ClaimOptions.ServerKey).
type claimRig struct {
	srv   *httptest.Server
	pin   tlspin.Pin
	token string
	conf  []byte // reply body
	ctype string
	code  int

	mu   sync.Mutex
	reqs int // requests that reached the handler
	used bool
}

func newClaimRig(t *testing.T, conf string) *claimRig {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	r := &claimRig{token: base64.RawURLEncoding.EncodeToString(b[:]), conf: []byte(conf), ctype: "application/octet-stream", code: http.StatusOK}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(r.serve))
	r.srv.Config.ErrorLog = nil
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	r.pin = tlspin.Of(r.srv.Certificate())
	return r
}

func (r *claimRig) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.reqs++
	ok := req.Method == http.MethodPost && req.URL.Path == "/claim/"+r.token && !r.used &&
		req.Header.Get("Content-Type") == "application/x-www-form-urlencoded" && req.Header.Get("Origin") == ""
	if ok {
		ok = req.ParseForm() == nil && req.PostForm.Get("confirm") == "1"
	}
	if ok {
		r.used = true
	}
	r.mu.Unlock()
	if !ok {
		http.Error(w, "invalid link", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", r.ctype)
	w.WriteHeader(r.code)
	_, _ = w.Write(r.conf)
}

func (r *claimRig) requests() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reqs
}

func (r *claimRig) link() string { return r.srv.URL + "/claim/" + r.token }

func otherPin(t *testing.T) tlspin.Pin {
	t.Helper()
	var p tlspin.Pin
	if _, err := rand.Read(p[:]); err != nil {
		t.Fatal(err)
	}
	return p
}

func noToken(t *testing.T, r *claimRig, what string, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), r.token) {
		t.Fatalf("%s: error contains the token: %v", what, err)
	}
}

func assertNoProfiles(t *testing.T, data string) {
	t.Helper()
	if _, err := os.Stat(Root(data)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("something left behind in %s: %v", Root(data), err)
	}
}

func TestClaimRightPin(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	k := newTestKeys(t)
	r := newClaimRig(t, k.confText("", ""))
	data := t.TempDir()
	res, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{ServerKey: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Link, r.token) || !strings.HasSuffix(res.Link, "/claim/...") {
		t.Fatalf("link %q", res.Link)
	}
	p, err := Load(data, "home")
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(r.srv.URL, "https://")
	hn, _, _ := net.SplitHostPort(host)
	want := []string{hn + ":51888", "192.168.210.188:51888"}
	if strings.Join(p.Endpoints, ",") != strings.Join(want, ",") {
		t.Fatalf("endpoints %v, want %v", p.Endpoints, want)
	}
	if p.ConsoleSPKISHA256 != r.pin.String() {
		t.Fatalf("pin %q", p.ConsoleSPKISHA256)
	}
	dir, _ := Dir(data, "home")
	s, err := LoadSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	if s.PrivateKey != k.priv || s.PresharedKey != k.psk || !s.HasPSK {
		t.Fatal("secrets differ from the delivered config")
	}
	// No plain-text copy anywhere in the profile.
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		b, _ := os.ReadFile(dir + string(os.PathSeparator) + e.Name())
		if strings.Contains(string(b), k.privB64) || strings.Contains(string(b), k.pskB64) || strings.Contains(string(b), r.token) {
			t.Fatalf("%s holds a secret or the token", e.Name())
		}
	}
	// The link is one-time: a second claim (another profile) gets 404.
	_, err = Claim(context.Background(), data, "again", r.link(), r.pin, ClaimOptions{ServerKey: true})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("reused link: %v", err)
	}
	noToken(t, r, "reused link", err)
	if _, err := os.Stat(Root(data) + string(os.PathSeparator) + "again"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed claim left a profile: %v", err)
	}
}

func TestClaimWrongPinSendsNothing(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	r := newClaimRig(t, newTestKeys(t).confText("", ""))
	data := t.TempDir()
	_, err := Claim(context.Background(), data, "home", r.link(), otherPin(t), ClaimOptions{})
	if !errors.Is(err, tlspin.ErrMismatch) || !errors.Is(err, ErrClaim) {
		t.Fatalf("wrong pin: %v", err)
	}
	if !strings.Contains(err.Error(), r.pin.String()) || !strings.Contains(err.Error(), "still unused") {
		t.Fatalf("error should name the actual pin and say the link is unused: %v", err)
	}
	if !strings.Contains(err.Error(), "Do not copy the received value") || !strings.Contains(err.Error(), "not talking to your own console") {
		t.Fatalf("pin mismatch without the do-not-copy warning: %v", err)
	}
	noToken(t, r, "wrong pin", err)
	if n := r.requests(); n != 0 {
		t.Fatalf("server saw %d requests", n)
	}
	assertNoProfiles(t, data)
}

// countListener counts accepted connections.
func countListener(t *testing.T) (addr string, accepted func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })
	return ln.Addr().String(), func() int {
		// A sentinel connection: everything dialled before it is
		// accepted before it.
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		deadline := time.Now().Add(5 * time.Second)
		for n.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		return int(n.Load()) - 1
	}
}

func TestClaimNoPinNoConnection(t *testing.T) {
	for _, s := range []string{"", "  ", strings.Repeat("0", 64), strings.Repeat("00:", 31) + "00", "xyz", strings.Repeat("a", 63), strings.Repeat("g", 64)} {
		if _, err := ParseClaimPin(s); !errors.Is(err, ErrNoPin) {
			t.Fatalf("pin %q accepted: %v", s, err)
		}
	}
	if p, err := ParseClaimPin(" " + strings.ToUpper(strings.Repeat("ab", 32)) + " "); err != nil || p.String() != strings.Repeat("ab", 32) {
		t.Fatalf("valid pin: %v %v", p, err)
	}
	addr, accepted := countListener(t)
	tok := strings.Repeat("A", claimclient.TokenLen)
	data := t.TempDir()
	_, err := Claim(context.Background(), data, "home", "https://"+addr+"/claim/"+tok, tlspin.Pin{}, ClaimOptions{})
	if !errors.Is(err, ErrNoPin) {
		t.Fatalf("zero pin: %v", err)
	}
	if _, err := claimclient.NewHTTPClient(tlspin.Pin{}, time.Second); !errors.Is(err, ErrNoPin) {
		t.Fatalf("client without pin: %v", err)
	}

	if n := accepted(); n != 0 {
		t.Fatalf("%d connections without a pin", n)
	}
	assertNoProfiles(t, data)
}

func TestClaimLinkForms(t *testing.T) {
	addr, accepted := countListener(t)
	tok := strings.Repeat("A", claimclient.TokenLen)
	data := t.TempDir()
	pin := otherPin(t)
	for _, u := range []string{
		"http://" + addr + "/claim/" + tok,
		"HTTP://" + addr + "/claim/" + tok,
		"ftp://" + addr + "/claim/" + tok,
		addr + "/claim/" + tok,
		"https://" + addr + "/claim/" + tok[1:],
		"https://" + addr + "/claim/" + tok + "?x=1",
		"https://" + addr + "/claim/" + tok + "#f",
		"https://user:pw@" + addr + "/claim/" + tok,
		"https://" + addr + "/other/" + tok,
		"https:///claim/" + tok,
		"https://" + addr + "/claim/" + tok[:42] + "%",
		"https://[::1]:7660/claim/" + tok,
		"https://[fe80::1%25eth0]:7660/claim/" + tok,
		"https://wölf.lan:7660/claim/" + tok,
		"https://xn--wlf-sna.lan:7660/claim/" + tok,
		"https://wolf_pc:7660/claim/" + tok,
		"https://192.168.1:7660/claim/" + tok,
		"https://0x7f.1:7660/claim/" + tok,
		"https://wolf%2elan:7660/claim/" + tok,
	} {
		_, err := Claim(context.Background(), data, "home", u, pin, ClaimOptions{})
		if !errors.Is(err, ErrClaim) {
			t.Fatalf("%s: %v", u, err)
		}
		if strings.Contains(err.Error(), tok[:40]) {
			t.Fatalf("%s: error repeats the token: %v", u, err)
		}
		if strings.HasPrefix(strings.ToLower(u), "http:") && !strings.Contains(err.Error(), "plain http:// refused") {
			t.Fatalf("%s: %v", u, err)
		}
	}
	if n := accepted(); n != 0 {
		t.Fatalf("%d connections for refused links", n)
	}
	l, err := claimclient.ParseLink(" https://Wolf.lan/claim/" + tok + " ")
	if err != nil || l.Host != "Wolf.lan:443" || l.Redacted() != "https://Wolf.lan:443/claim/..." {
		t.Fatalf("%+v %v", l, err)
	}
	// What the console prints (LAN IPv4, host names) still parses.
	for _, h := range []string{"192.168.210.188:7660", "10.0.0.2:7660", "127.0.0.1:7660", "localhost:7660", "homepc:7660", "HomePC.lan:7660"} {
		if l, err := claimclient.ParseLink("https://" + h + "/claim/" + tok); err != nil || l.Host != h {
			t.Fatalf("%s: %+v %v", h, l, err)
		}
	}
	_, err = claimclient.ParseLink("https://[fd00::1]:7660/claim/" + tok)
	if err == nil || !strings.Contains(err.Error(), "IPv4 address or an ASCII host name") || strings.Contains(err.Error(), tok[:20]) {
		t.Fatalf("IPv6 link: %v", err)
	}
	assertNoProfiles(t, data)
}

// TestClaimHTTPClient: claim uses the shared pinned client (its checks are
// tested in internal/tlspin) with one connection per request, the claim
// header cap and timeout.
func TestClaimHTTPClient(t *testing.T) {
	hc, err := claimclient.NewHTTPClient(otherPin(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tr := hc.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.TLSClientConfig != nil || !tr.DisableKeepAlives || tr.DialTLSContext == nil ||
		tr.MaxResponseHeaderBytes != claimclient.MaxHeader || tr.ResponseHeaderTimeout != time.Second || hc.Timeout != time.Second {
		t.Fatal("transport must have no proxy, no keep-alive, only the pinned dial and the claim limits")
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("plain dial allowed")
	}
}

func TestClaimBadReplyLeavesNothing(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	k := newTestKeys(t)
	cases := []struct {
		name string
		set  func(r *claimRig)
		want string
	}{
		{"bad conf", func(r *claimRig) { r.conf = []byte(k.confText("PostUp = calc.exe", "")) }, "nothing was saved here"},
		{"not a conf", func(r *claimRig) { r.conf = []byte("<html>hello</html>") }, "nothing was saved here"},
		{"too large", func(r *claimRig) { r.conf = make([]byte, MaxConfSize+1) }, "larger than"},
		{"html", func(r *claimRig) { r.ctype = "text/html; charset=utf-8" }, "not a device config"},
		{"503", func(r *claimRig) { r.code = http.StatusServiceUnavailable }, "HTTP 503"},
		{"redirect", func(r *claimRig) { r.code = http.StatusFound }, "HTTP 302"},
	}
	for _, c := range cases {
		r := newClaimRig(t, k.confText("", ""))
		c.set(r)
		data := t.TempDir()
		_, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{ServerKey: true})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", c.name, err)
		}
		noToken(t, r, c.name, err)
		if strings.Contains(err.Error(), k.privB64) || strings.Contains(err.Error(), k.pskB64) {
			t.Fatalf("%s: error leaks a key: %v", c.name, err)
		}
		assertNoProfiles(t, data)
	}
}

func TestClaimExistingProfileNotBurned(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	k := newTestKeys(t)
	data := t.TempDir()
	if _, err := Import(data, "home", []byte(k.confText("", ""))); err != nil {
		t.Fatal(err)
	}
	r := newClaimRig(t, k.confText("", ""))
	_, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing profile: %v", err)
	}
	if n := r.requests(); n != 0 {
		t.Fatalf("link spent although the profile exists (%d requests)", n)
	}
}

func TestClaimEndpoints(t *testing.T) {
	for _, c := range []struct {
		host string
		conf []string
		want string
	}{
		{"192.168.210.188", []string{"wolf.example.net:51888"}, "192.168.210.188:51888,wolf.example.net:51888"},
		{"192.168.210.188", []string{"192.168.210.188:51888"}, "192.168.210.188:51888"},
		{"wolf.lan", []string{"203.0.113.7:51888"}, "wolf.lan:51888,203.0.113.7:51888"},
		{"fe80::1", []string{"203.0.113.7:51888"}, "203.0.113.7:51888"},
		{"192.168.210.188", []string{}, ""},
	} {
		if got := strings.Join(claimclient.Endpoints(c.host, c.conf), ","); got != c.want {
			t.Fatalf("%s %v: %s, want %s", c.host, c.conf, got, c.want)
		}
	}
}

func TestProfileConsolePinValidated(t *testing.T) {
	p, _ := testProfile(t)
	for _, v := range []string{strings.Repeat("0", 64), strings.Repeat("AB", 32), "ab:cd", "x"} {
		p.ConsoleSPKISHA256 = v
		if p.Validate() == nil {
			t.Fatalf("console pin %q accepted", v)
		}
	}
	p.ConsoleSPKISHA256 = strings.Repeat("ab", 32)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}

// spentRig is a pinned TLS console that reads the whole claim request
// and then fails: hang waits until the client gives up, otherwise the
// connection is dropped without a reply.
func spentRig(t *testing.T, hang bool) (link, token string, pin tlspin.Pin, got func() int) {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	token = base64.RawURLEncoding.EncodeToString(b[:])
	var n atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.ReadAll(req.Body)
		n.Add(1)
		if hang {
			<-req.Context().Done()
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = c.Close()
		}
	}))
	srv.Config.ErrorLog = nil
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/claim/" + token, token, tlspin.Of(srv.Certificate()), func() int { return int(n.Load()) }
}

func TestClaimFailureAfterSendMayBeUsed(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	for _, hang := range []bool{false, true} {
		link, token, pin, got := spentRig(t, hang)
		data := t.TempDir()
		_, err := Claim(context.Background(), data, "home", link, pin, ClaimOptions{ServerKey: true, Timeout: 500 * time.Millisecond})
		if !errors.Is(err, ErrClaim) || !strings.Contains(err.Error(), "may be used up") || !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "revoke") {
			t.Fatalf("hang=%v: %v", hang, err)
		}
		if strings.Contains(err.Error(), "still unused") || strings.Contains(err.Error(), token) {
			t.Fatalf("hang=%v: wrong or leaking message: %v", hang, err)
		}
		if got() != 1 {
			t.Fatalf("hang=%v: console saw %d requests", hang, got())
		}
		assertNoProfiles(t, data)
	}
}

func TestClaimFailureBeforeSendStillUnused(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	r := newClaimRig(t, newTestKeys(t).confText("", ""))
	// A listener that drops every connection: the TLS handshake fails.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	addr := ln.Addr().String()
	cases := map[string]struct {
		link string
		pin  tlspin.Pin
	}{
		"tls handshake": {"https://" + addr + "/claim/" + r.token, r.pin},
		"pin mismatch":  {r.link(), otherPin(t)},
	}
	for name, c := range cases {
		data := t.TempDir()
		_, err := Claim(context.Background(), data, "home", c.link, c.pin, ClaimOptions{Timeout: 2 * time.Second})
		if !errors.Is(err, ErrClaim) || !strings.Contains(err.Error(), "still unused") || strings.Contains(err.Error(), "may be used up") {
			t.Fatalf("%s: %v", name, err)
		}
		noToken(t, r, name, err)
		assertNoProfiles(t, data)
	}
	if accepted.Load() == 0 {
		t.Fatal("the handshake case never connected")
	}
	if n := r.requests(); n != 0 {
		t.Fatalf("console saw %d requests", n)
	}
}

func TestClaimBadReplyAfter200MayBeUsed(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	r := newClaimRig(t, "not a config")
	r.ctype = "text/html"
	data := t.TempDir()
	_, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{ServerKey: true})
	if !errors.Is(err, ErrClaim) || !strings.Contains(err.Error(), "may be used up") {
		t.Fatalf("wrong content type after 200: %v", err)
	}
	noToken(t, r, "bad reply", err)
	assertNoProfiles(t, data)
}

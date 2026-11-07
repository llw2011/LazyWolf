package client

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/keys"
	"lazywolf/internal/secret"
	"lazywolf/internal/tlspin"
)

// keyRig is a TLS console speaking the client-key claim contract
// (client-key/1 consoles). The handler records every POST body.
type keyRig struct {
	srv   *httptest.Server
	pin   tlspin.Pin
	token string
	k     testKeys // srv and psk are the console's; priv is unused
	mode  string   // X-LazyWolf-Claim on GET; "" = an older console
	// reply, when set, replaces the normal JSON answer to a POST.
	reply func(w http.ResponseWriter, pub string)

	mu     sync.Mutex
	gets   int
	posts  int
	bodies []string
	used   bool
}

func newKeyRig(t *testing.T) *keyRig {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	r := &keyRig{token: base64.RawURLEncoding.EncodeToString(b[:]), k: newTestKeys(t), mode: claimclient.ModeClientKey}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(r.serve))
	r.srv.Config.ErrorLog = nil
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	r.pin = tlspin.Of(r.srv.Certificate())
	return r
}

func (r *keyRig) link() string { return r.srv.URL + "/claim/" + r.token }

func (r *keyRig) jsonReply(pub string) map[string]any {
	return map[string]any{
		"format":               claimclient.ReplyFormat,
		"device":               map[string]string{"id": "dev_1", "name": "laptop"},
		"public_key":           pub,
		"address":              "10.66.66.3/32",
		"dns":                  []string{"10.66.66.1"},
		"mtu":                  1412,
		"server_public_key":    r.k.srv.String(),
		"allowed_ips":          []string{"10.66.66.1/32", "10.66.67.0/24"},
		"endpoints":            []string{"127.0.0.1:51888", "vpn.example.com:51888"},
		"persistent_keepalive": 25,
		"preshared_key":        r.k.pskB64,
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (r *keyRig) serve(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path != "/claim/"+r.token {
		http.Error(w, "invalid link", http.StatusNotFound)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if req.Method == http.MethodGet {
		r.gets++
		if r.used {
			http.Error(w, "invalid link", http.StatusNotFound)
			return
		}
		if r.mode != "" {
			w.Header().Set(claimclient.ModeHeader, r.mode)
		}
		_, _ = io.WriteString(w, "<html>claim</html>")
		return
	}
	r.posts++
	b, _ := io.ReadAll(req.Body)
	r.bodies = append(r.bodies, string(b))
	form, err := url.ParseQuery(string(b))
	if r.used || err != nil || req.Method != http.MethodPost || form.Get("confirm") != "1" || req.Header.Get("Origin") != "" ||
		req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || req.Header.Get("Accept") != "application/json" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "claim_invalid", "message": "invalid link"})
		return
	}
	pub := form.Get("public_key")
	if _, err := keys.ParsePublicKey(pub); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_public_key", "message": "public_key refused; the link is still unused"})
		return
	}
	if r.reply != nil {
		r.reply(w, pub)
		return
	}
	r.used = true
	writeJSON(w, http.StatusOK, r.jsonReply(pub))
}

func (r *keyRig) counts() (gets, posts int, bodies []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gets, r.posts, append([]string(nil), r.bodies...)
}

func noKeyRigToken(t *testing.T, r *keyRig, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), r.token) {
		t.Fatalf("error contains the token: %v", err)
	}
}

func TestClaimClientKeyDefault(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	r := newKeyRig(t)
	data := t.TempDir()
	res, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.ClientKey || strings.Contains(res.Link, r.token) {
		t.Fatalf("result %+v", res)
	}
	gets, posts, bodies := r.counts()
	if gets != 1 || posts != 1 {
		t.Fatalf("GET %d, POST %d", gets, posts)
	}
	dir, err := Dir(data, "home")
	if err != nil {
		t.Fatal(err)
	}
	s, err := LoadSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	if s.PrivateKey.IsZero() || !s.HasPSK || s.PresharedKey != r.k.psk {
		t.Fatal("secrets.dpapi does not hold a private key and the console's PSK")
	}
	pub, err := s.PrivateKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	// The request held exactly confirm and our public key, never the
	// private key (in any encoding).
	priv := string(s.PrivateKey.AppendBase64(nil))
	wantBody := url.Values{"confirm": {"1"}, "public_key": {pub.String()}}.Encode()
	if bodies[0] != wantBody {
		t.Fatalf("request body %q, want %q", bodies[0], wantBody)
	}
	for _, enc := range []string{priv, url.QueryEscape(priv), base64.RawURLEncoding.EncodeToString(s.PrivateKey[:])} {
		if strings.Contains(bodies[0], enc) {
			t.Fatal("the private key was sent")
		}
	}
	p, err := Load(data, "home")
	if err != nil {
		t.Fatal(err)
	}
	if p.ServerPublicKey != r.k.srv || p.Address.String() != "10.66.66.3/32" || p.MTU != 1412 || !p.PresharedKey ||
		p.PersistentKeepalive != 25 || len(p.AllowedIPs) != 2 || p.ConsoleSPKISHA256 != r.pin.String() {
		t.Fatalf("profile %+v", p)
	}
	// The link host was 127.0.0.1 too: no duplicate.
	if strings.Join(p.Endpoints, ",") != "127.0.0.1:51888,vpn.example.com:51888" {
		t.Fatalf("endpoints %v", p.Endpoints)
	}
	// Second use: the GET check reports 404, no POST is made.
	_, err = Claim(context.Background(), data, "again", r.link(), r.pin, ClaimOptions{})
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatal(err)
	}
	if _, posts, _ := r.counts(); posts != 1 {
		t.Fatal("a POST was made after the check said 404")
	}
}

func TestClaimClientKeyOldConsole(t *testing.T) {
	for _, mode := range []string{"", "client-key/2", "server-key"} {
		r := newKeyRig(t)
		r.mode = mode
		data := t.TempDir()
		_, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{})
		if !errors.Is(err, ErrClaim) || !strings.Contains(err.Error(), "too old for client-key/1") ||
			!strings.Contains(err.Error(), "-server-key") || !strings.Contains(err.Error(), "still unused") {
			t.Fatalf("mode %q: %v", mode, err)
		}
		noKeyRigToken(t, r, err)
		if _, posts, _ := r.counts(); posts != 0 {
			t.Fatalf("mode %q: %d POSTs to an old console (no automatic fallback)", mode, posts)
		}
		assertNoProfiles(t, data)
	}
}

// otherPriv is a throwaway private key value for the private_key field.
func otherPriv(t *testing.T) string {
	k, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return string(k.AppendBase64(nil))
}

func TestClaimClientKeyBadReplies(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	mod := func(f func(m map[string]any)) func(*keyRig) {
		return func(r *keyRig) {
			r.reply = func(w http.ResponseWriter, pub string) {
				m := r.jsonReply(pub)
				f(m)
				writeJSON(w, http.StatusOK, m)
			}
		}
	}
	other, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _ := other.PublicKey()
	cases := []struct {
		name string
		set  func(*keyRig)
		want []string
	}{
		{"400 refused key", func(r *keyRig) {
			r.reply = func(w http.ResponseWriter, _ string) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_public_key", "message": "public_key is already used by another device\x07; the link is still unused"})
			}
		}, []string{"HTTP 400", "already used by another device", "still unused"}},
		{"server-generated conf", func(r *keyRig) {
			r.reply = func(w http.ResponseWriter, _ string) {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = io.WriteString(w, r.k.confText("", ""))
			}
		}, []string{"discarded unread", "revoke"}},
		{"private_key field", mod(func(m map[string]any) { m["private_key"] = otherPriv(t) }), []string{"private_key", "may be used up"}},
		{"echo mismatch", mod(func(m map[string]any) { m["public_key"] = otherPub.String() }), []string{"not the key this client sent"}},
		{"wrong format", mod(func(m map[string]any) { m["format"] = "lazywolf-claim/2" }), []string{"format"}},
		{"no psk", mod(func(m map[string]any) { delete(m, "preshared_key") }), []string{"preshared_key"}},
		{"bad endpoint", mod(func(m map[string]any) { m["endpoints"] = []string{"-bad-"} }), []string{"nothing was saved here"}},
		{"html", func(r *keyRig) {
			r.reply = func(w http.ResponseWriter, _ string) {
				w.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(w, "<html>")
			}
		}, []string{"not a claim reply"}},
	}
	for _, c := range cases {
		r := newKeyRig(t)
		c.set(r)
		data := t.TempDir()
		_, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{})
		if !errors.Is(err, ErrClaim) {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Fatalf("%s: %q not in %v", c.name, w, err)
			}
		}
		if strings.Contains(err.Error(), "\x07") || strings.Contains(err.Error(), r.k.pskB64) || strings.Contains(err.Error(), r.k.privB64) {
			t.Fatalf("%s: error carries a control character or a secret: %v", c.name, err)
		}
		noKeyRigToken(t, r, err)
		assertNoProfiles(t, data)
	}
}

// A failure of the GET check never says the link may be used up.
func TestClaimClientKeyProbeFailureUnused(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
	}))
	srv.Config.ErrorLog = nil
	srv.StartTLS()
	t.Cleanup(srv.Close)
	var b [32]byte
	_, _ = rand.Read(b[:])
	data := t.TempDir()
	_, err := Claim(context.Background(), data, "home", srv.URL+"/claim/"+base64.RawURLEncoding.EncodeToString(b[:]), tlspin.Of(srv.Certificate()), ClaimOptions{})
	if !errors.Is(err, ErrClaim) || !strings.Contains(err.Error(), "still unused") || strings.Contains(err.Error(), "may be used up") {
		t.Fatal(err)
	}
	assertNoProfiles(t, data)
}

// tripwireBody fails the test on any Read.
type tripwireBody struct {
	t      *testing.T
	mu     sync.Mutex
	reads  int
	closes int
}

func (b *tripwireBody) Read([]byte) (int, error) {
	b.mu.Lock()
	b.reads++
	b.mu.Unlock()
	b.t.Error("the octet-stream reply body was read")
	return 0, io.EOF
}

func (b *tripwireBody) Close() error {
	b.mu.Lock()
	b.closes++
	b.mu.Unlock()
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// In JSON mode a 200 application/octet-stream reply (a console that made
// the key pair itself) is closed without a single Read.
func TestClaimClientKeyOctetStreamNotRead(t *testing.T) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	link, err := claimclient.ParseLink("https://192.0.2.1:7660/claim/" + base64.RawURLEncoding.EncodeToString(b[:]))
	if err != nil {
		t.Fatal(err)
	}
	body := &tripwireBody{t: t}
	hc := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header:        http.Header{"Content-Type": {"application/octet-stream"}},
			Body:          body,
			ContentLength: -1,
			Request:       req,
		}, nil
	})}
	priv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zero()
	pub, _ := priv.PublicKey()
	reply, err := claimclient.PostKey(context.Background(), hc, link, pub)
	if reply != nil || !errors.Is(err, ErrClaim) || !strings.Contains(err.Error(), "discarded unread") || !strings.Contains(err.Error(), "revoke") {
		t.Fatalf("reply %d bytes, err %v", len(reply), err)
	}
	body.mu.Lock()
	defer body.mu.Unlock()
	if body.reads != 0 || body.closes != 1 {
		t.Fatalf("body read %d times, closed %d times; want 0 and 1", body.reads, body.closes)
	}
}

// Over the real pinned transport, closing the unread body does not drain
// it: the connection is dropped, so the console's write of a large body
// fails long before its end.
func TestClaimClientKeyOctetStreamNotDrained(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	const total = 64 << 20
	r := newKeyRig(t)
	wrote := make(chan int64, 1)
	r.reply = func(w http.ResponseWriter, _ string) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		chunk := make([]byte, 32<<10)
		var n int64
		for n < total {
			m, err := w.Write(chunk)
			n += int64(m)
			if err != nil {
				break
			}
		}
		wrote <- n
	}
	data := t.TempDir()
	_, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{})
	if !errors.Is(err, ErrClaim) || !strings.Contains(err.Error(), "discarded unread") {
		t.Fatalf("claim: %v", err)
	}
	select {
	case n := <-wrote:
		if n >= total {
			t.Fatalf("the console wrote all %d bytes: the body was drained", n)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the console's write did not fail: the connection was not dropped")
	}
	assertNoProfiles(t, data)
}

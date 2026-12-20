package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/client"
	"lazywolf/internal/keys"
	"lazywolf/internal/secret"
	"lazywolf/internal/tlspin"
)

// TestClientClaimCommand drives client claim through the CLI: missing,
// zero and wrong pins, http://, and a good claim. Neither the token nor a
// key ever reaches stdout/stderr.
func TestClientClaimCommand(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	priv, _ := keys.NewPrivateKey()
	psk, _ := keys.NewPresharedKey()
	sp, _ := keys.NewPrivateKey()
	srv, _ := sp.PublicKey()
	privB64, pskB64 := string(priv.AppendBase64(nil)), string(psk.AppendBase64(nil))
	conf := "[Interface]\nPrivateKey = " + privB64 + "\nAddress = 10.66.66.9/32\n\n[Peer]\nPublicKey = " + srv.String() +
		"\nPresharedKey = " + pskB64 + "\nEndpoint = 203.0.113.7:51888\nAllowedIPs = 10.66.67.0/24\n"
	var b [32]byte
	_, _ = rand.Read(b[:])
	tok := base64.RawURLEncoding.EncodeToString(b[:])
	var reqs, posts atomic.Int32
	var modern atomic.Bool // the console offers client-key/1
	var bodies []string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		if r.URL.Path != "/claim/"+tok {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			if modern.Load() {
				w.Header().Set("X-LazyWolf-Claim", "client-key/1")
			}
			_, _ = w.Write([]byte("<html>claim</html>"))
			return
		}
		posts.Add(1)
		_ = r.ParseForm()
		bodies = append(bodies, r.PostForm.Encode())
		if pub := r.PostForm.Get("public_key"); pub != "" && r.Header.Get("Accept") == "application/json" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"format": "lazywolf-claim/1", "device": map[string]string{"id": "dev_1", "name": "lab"},
				"public_key": pub, "address": "10.66.66.9/32", "dns": []string{}, "mtu": 1412,
				"server_public_key": srv.String(), "allowed_ips": []string{"10.66.67.0/24"},
				"endpoints": []string{"127.0.0.1:51888", "203.0.113.7:51888"}, "persistent_keepalive": 25,
				"preshared_key": pskB64,
			})
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte(conf))
	}))
	defer ts.Close()
	pin := tlspin.Of(ts.Certificate())
	link := ts.URL + "/claim/" + tok
	data := t.TempDir()

	run := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		code := runClient(append(args, "-data", data), &out, &errb)
		text := out.String() + errb.String()
		for _, s := range []string{tok, privB64, pskB64} {
			if strings.Contains(text, s) {
				t.Fatalf("%v: output leaks a secret or the token:\n%s", args[:1], text)
			}
		}
		return code, text
	}
	wrong := strings.Repeat("ab", 32)
	code0, err := claimuri.Build(link, pin.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"claim", link}, 2, "needs -tls-spki-sha256"},
		{[]string{"claim", link, "-tls-spki-sha256", ""}, 2, "needs -tls-spki-sha256"},
		{[]string{"claim", link, "-tls-spki-sha256", strings.Repeat("0", 64)}, 2, "all-zero"},
		{[]string{"claim", link, "-tls-spki-sha256", "nothex"}, 2, "needs -tls-spki-sha256"},
		{[]string{"claim", "-tls-spki-sha256", pin.String()}, 2, "expected one https://"},
		{[]string{"claim", strings.Replace(link, "https:", "http:", 1), "-tls-spki-sha256", pin.String()}, 1, "plain http:// refused"},
		{[]string{"claim", link, "-tls-spki-sha256", wrong}, 1, "does not match the pin"},
		{[]string{"claim", code0, "-tls-spki-sha256", wrong}, 2, "does not match the pin inside the lazywolf://claim code"},
		{[]string{"claim", code0, "-tls-spki-sha256", "nothex"}, 2, "the -tls-spki-sha256 value is not a valid pin"},
		{[]string{"claim", code0, "-tls-spki-sha256", code0}, 2, "the -tls-spki-sha256 value is not a valid pin (tlspin: this is a claim link or claim code, not a pin)"},
		{[]string{"claim", code0, "-tls-spki-sha256", link}, 2, "the -tls-spki-sha256 value is not a valid pin (tlspin: this is a claim link or claim code, not a pin)"},
		{[]string{"claim", link, "-tls-spki-sha256", link}, 2, "needs -tls-spki-sha256"},
		{[]string{"claim", link, "-tls-spki-sha256", code0}, 2, "needs -tls-spki-sha256"},
		{[]string{"claim", strings.Replace(code0, "v=1", "v=2", 1)}, 2, "unsupported version"},
		{[]string{"claim", strings.ToUpper(code0)}, 2, "claim code"},
	} {
		code, text := run(c.args...)
		if strings.Contains(text, code0) || strings.Contains(text, url.QueryEscape(link)) {
			t.Fatalf("%v: output repeats the claim code", c.args)
		}
		if code != c.code || !strings.Contains(text, c.want) {
			t.Fatalf("%v: exit %d, output:\n%s", c.args, code, text)
		}
	}
	if n := reqs.Load(); n != 0 {
		t.Fatalf("server saw %d requests before a good claim", n)
	}
	// An older console (no client-key/1): a clear failure, no POST, no
	// automatic fallback.
	code, text := run("claim", "-name", "lab", link, "-tls-spki-sha256", pin.String())
	if code != 1 || !strings.Contains(text, "too old for client-key/1") || !strings.Contains(text, "-server-key") || posts.Load() != 0 {
		t.Fatalf("old console: exit %d, %d POSTs\n%s", code, posts.Load(), text)
	}
	modern.Store(true)
	code, text = run("claim", "-name", "lab", link, "-tls-spki-sha256", strings.ToUpper(pin.String()))
	if code != 0 || !strings.Contains(text, "matched pin "+pin.String()) || !strings.Contains(text, "endpoint 1. 127.0.0.1:51888") ||
		!strings.Contains(text, "endpoint 2. 203.0.113.7:51888") || !strings.Contains(text, "/claim/...") ||
		!strings.Contains(text, "generated on this PC") {
		t.Fatalf("claim: exit %d\n%s", code, text)
	}
	dir, _ := client.Dir(data, "lab")
	sec, err := client.LoadSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	mine := string(sec.PrivateKey.AppendBase64(nil))
	sec.Zero()
	if len(bodies) != 1 || strings.Contains(bodies[0], mine) || strings.Contains(bodies[0], url.QueryEscape(mine)) || !strings.Contains(bodies[0], "public_key=") {
		t.Fatal("the claim request carried the private key or no public key")
	}
	// -server-key: the older contract, chosen explicitly.
	code, text = run("claim", "-server-key", "-name", "lab2", link, "-tls-spki-sha256", pin.String())
	if code != 0 || !strings.Contains(text, "generated by the console") || !strings.Contains(text, "endpoint 2. 203.0.113.7:51888") {
		t.Fatalf("claim -server-key: exit %d\n%s", code, text)
	}
	if code, text = run("remove", "-name", "lab2"); code != 0 {
		t.Fatalf("remove: %s", text)
	}
	code, text = run("status", "-name", "lab")
	if code != 0 || !strings.Contains(text, "TLS SPKI pin "+pin.String()) {
		t.Fatalf("status: exit %d\n%s", code, text)
	}
	if _, err := client.Load(data, "lab"); err != nil {
		t.Fatal(err)
	}
	if code, text = run("remove", "-name", "lab"); code != 0 {
		t.Fatalf("remove: %s", text)
	}
	// The console's claim code: the pin comes from its spki (a matching
	// flag in another case is accepted).
	upper := strings.Replace(code0, claimuri.Prefix, strings.ToUpper(claimuri.Prefix), 1)
	for i, extra := range [][]string{nil, {"-tls-spki-sha256", strings.ToUpper(pin.String())}} {
		in := "  " + code0 + " "
		if i == 1 {
			in = upper // QR alphanumeric mode upper-cases the prefix
		}
		code, text = run(append([]string{"claim", "-name", "lab3", in}, extra...)...)
		if code != 0 || !strings.Contains(text, "matched pin "+pin.String()) || !strings.Contains(text, "/claim/...") {
			t.Fatalf("claim code %d: exit %d\n%s", i, code, text)
		}
		if code, text = run("remove", "-name", "lab3"); code != 0 {
			t.Fatalf("remove: %s", text)
		}
	}
}

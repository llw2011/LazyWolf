package lwmobile

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

// console is a TLS test console speaking the client-key claim contract.
type console struct {
	srv                 *httptest.Server
	pin                 tlspin.Pin
	token               string
	psk                 []byte
	status              int // != 0: refuse the POST with it
	probeStatus         int
	oldServer           bool
	dropProbe, dropPost bool
	badReply            bool
	deviceID            string
	catalogVersion      int

	mu       sync.Mutex
	pub      string
	posts    int
	requests int
	used     bool

	relay     map[string]string // optional claim relay object
	relayOnly bool
}

func newConsole(t *testing.T) *console {
	t.Helper()
	var b [32]byte
	rand.Read(b[:])
	c := &console{token: base64.RawURLEncoding.EncodeToString(b[:]), psk: make([]byte, 32)}
	rand.Read(c.psk)
	c.srv = httptest.NewUnstartedServer(http.HandlerFunc(c.serve))
	c.srv.Config.ErrorLog = nil
	c.srv.StartTLS()
	t.Cleanup(c.srv.Close)
	c.pin = tlspin.Of(c.srv.Certificate())
	return c
}

func (c *console) link() string { return c.srv.URL + "/claim/" + c.token }

func (c *console) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests++
	if r.URL.Path != "/claim/"+c.token || c.used {
		http.Error(w, "invalid link", http.StatusNotFound)
		return
	}
	if r.Method == http.MethodGet {
		if c.dropProbe {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		if c.probeStatus != 0 {
			w.WriteHeader(c.probeStatus)
			return
		}
		if !c.oldServer {
			w.Header().Set(claimclient.ModeHeader, claimclient.ModeClientKey)
		}
		io.WriteString(w, "<html>claim</html>")
		return
	}
	c.posts++
	if c.dropPost {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
		return
	}
	b, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(b))
	if c.status != 0 || form.Get("confirm") != "1" || form.Get("private_key") != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(max(c.status, 400))
		io.WriteString(w, `{"error":"claim_invalid","message":"invalid link"}`)
		return
	}
	c.pub = form.Get("public_key")
	c.used = true
	w.Header().Set("Content-Type", "application/json")
	if c.badReply {
		io.WriteString(w, "not JSON")
		return
	}
	deviceID := c.deviceID
	if deviceID == "" {
		deviceID = "dev_1"
	}
	body := map[string]any{
		"format":               claimclient.ReplyFormat,
		"device":               map[string]string{"id": deviceID, "name": "phone"},
		"public_key":           c.pub,
		"address":              "10.66.66.4/32",
		"dns":                  []string{"10.66.66.1"},
		"server_public_key":    serverPub.String(),
		"allowed_ips":          []string{"10.66.66.1/32", "10.66.67.0/24"},
		"endpoints":            []string{"vpn.example.com:51888", "[2001:db8::1]:51888", "VPN.example.com:51888"},
		"persistent_keepalive": 25,
		"preshared_key":        base64.StdEncoding.EncodeToString(c.psk),
		"catalog_version":      c.catalogVersion,
	}
	if c.relay != nil {
		body["relay"] = c.relay
		eps := body["endpoints"].([]string)
		if c.relayOnly {
			eps = nil
			body["path"] = "relay-tls"
		}
		body["endpoints"] = append(eps, "relay://"+c.relay["url"])
	}
	json.NewEncoder(w).Encode(body)
}

func TestClaim(t *testing.T) {
	c := newConsole(t)
	code, err := claimuri.Build(c.link(), c.pin.String())
	if err != nil {
		t.Fatal(err)
	}
	info, err := resolveClaimInput(code, "")
	if err != nil || strings.Contains(info, c.token) || !strings.Contains(info, c.pin.String()) {
		t.Fatalf("%s %v", info, err)
	}
	priv := make([]byte, 32)
	rand.Read(priv)
	priv[0] |= 7 // clamping must clear these
	psk := make([]byte, 32)
	out, err := claim(context.Background(), code, "", "home", priv, psk, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, c.token) || strings.Contains(out, base64.StdEncoding.EncodeToString(c.psk)) {
		t.Fatal("profile JSON holds a secret")
	}
	if string(psk) != string(c.psk) {
		t.Fatal("pskOut is not the console's preshared key")
	}
	if priv[0]&7 != 0 || priv[31]&0x80 != 0 || priv[31]&0x40 == 0 {
		t.Fatal("private key not clamped in place")
	}
	var k keys.PrivateKey
	copy(k[:], priv)
	pub, _ := k.PublicKey()
	if pub.String() != c.pub {
		t.Fatal("the console got another public key")
	}
	p, err := parseProfile(out)
	if err != nil {
		t.Fatal(err)
	}
	host := strings.Split(c.srv.Listener.Addr().String(), ":")[0]
	if !slices.Equal(p.Endpoints, []string{host + ":51888", "vpn.example.com:51888"}) || p.MTU != defaultMTU ||
		!p.PresharedKey || p.DeviceID != "dev_1" || p.ConsoleSPKISHA256 != c.pin.String() || p.Name != "home" {
		t.Fatalf("%s", out)
	}
	// The profile and keys start the tunnel (fake core).
	r := newRig(t)
	r.answer(host+":51888", "203.0.113.5:51888")
	r.e.networkChanged("192.168.1.5")
	if err := r.e.start(5, out, priv, psk); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if !isZero(priv) || !isZero(psk) || !r.gotPSK {
		t.Fatal("keys not handed over")
	}
	r.e.stop()

	// Used link: error, pskOut zeroed, no token in the message.
	psk = make([]byte, 32)
	psk[0] = 1
	_, err = claim(context.Background(), c.link(), c.pin.String(), "home", newKey(t), psk, make([]byte, 32))
	if err == nil || strings.Contains(err.Error(), c.token) || !isZero(psk) {
		t.Fatalf("second claim: %v", err)
	}
	wantCode(t, err, CodeClaimGone)
	// Wrong pin: refused before any POST.
	c2 := newConsole(t)
	_, err = claim(context.Background(), c2.link(), strings.Repeat("ab", 32), "home", newKey(t), make([]byte, 32), make([]byte, 32))
	if err == nil || strings.Contains(err.Error(), c2.token) || c2.posts != 0 {
		t.Fatalf("wrong pin: %v posts %d", err, c2.posts)
	}
	wantCode(t, err, CodePinMismatch)
	// Argument checks.
	if _, err := claim(context.Background(), c2.link(), c2.pin.String(), "home", newKey(t), make([]byte, 31), make([]byte, 32)); err != errPSKOut {
		t.Fatal(err)
	}
	if _, err := claim(context.Background(), c2.link(), c2.pin.String(), "home", newKey(t), make([]byte, 32), make([]byte, 31)); err != errRelayOut {
		t.Fatal(err)
	}
	if _, err := claim(context.Background(), c2.link(), c2.pin.String(), "home", make([]byte, 16), make([]byte, 32), make([]byte, 32)); err != errPriv {
		t.Fatal(err)
	}
	if _, err := claim(context.Background(), c2.link(), c2.pin.String(), "Bad Name", newKey(t), make([]byte, 32), make([]byte, 32)); codeOf(err) != CodeName {
		t.Fatalf("bad name: %v", err)
	}
	if c2.posts != 0 {
		t.Fatal("posted despite bad arguments")
	}
}

func TestClaimRejectsZeroPrivateKeyBeforeRequest(t *testing.T) {
	c := newConsole(t)
	priv := make([]byte, keys.Len)
	psk := make([]byte, keys.Len)
	for i := range psk {
		psk[i] = 1
	}
	_, err := claim(context.Background(), c.link(), c.pin.String(), "home", priv, psk, make([]byte, 32))
	wantCode(t, err, CodePriv)
	if !isZero(priv) || !isZero(psk) {
		t.Fatal("zero private key was changed or failed claim kept PSK output")
	}
	c.mu.Lock()
	requests, posts, used := c.requests, c.posts, c.used
	c.mu.Unlock()
	if requests != 0 || posts != 0 || used {
		t.Fatalf("invalid key reached console: requests %d posts %d used %t", requests, posts, used)
	}
	// Reusing the same link with a generated key must still succeed.
	if _, err := claim(context.Background(), c.link(), c.pin.String(), "home", newKey(t), psk, make([]byte, 32)); err != nil {
		t.Fatalf("zero-key rejection consumed the link: %v", err)
	}
}

func TestClaimRefused(t *testing.T) {
	c := newConsole(t)
	c.status = http.StatusConflict
	psk := make([]byte, 32)
	_, err := claim(context.Background(), c.link(), c.pin.String(), "home", newKey(t), psk, make([]byte, 32))
	if err == nil || strings.Contains(err.Error(), c.token) || !isZero(psk) {
		t.Fatalf("err %v", err)
	}
	wantCode(t, err, CodeClaimUncertain)
}

func TestClaimRecoveryCodes(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		setup      func(*console)
	}{
		{"probe gone", CodeClaimGone, func(c *console) { c.probeStatus = http.StatusNotFound }},
		{"post gone", CodeClaimGone, func(c *console) { c.status = http.StatusNotFound }},
		{"probe throttled", CodeClaimThrottled, func(c *console) { c.probeStatus = http.StatusTooManyRequests }},
		{"post throttled", CodeClaimThrottled, func(c *console) { c.status = http.StatusTooManyRequests }},
		{"old server", CodeClaimOldServer, func(c *console) { c.oldServer = true }},
		{"probe interrupted", CodeClaimUnavailable, func(c *console) { c.dropProbe = true }},
		{"post interrupted", CodeClaimUncertain, func(c *console) { c.dropPost = true }},
		{"post unknown", CodeClaimUncertain, func(c *console) { c.status = http.StatusInternalServerError }},
		{"post refused", CodeClaim, func(c *console) { c.status = http.StatusBadRequest }},
		{"bad delivered reply", CodeClaimReply, func(c *console) { c.badReply = true }},
		{"bad delivered profile", CodeClaimReply, func(c *console) { c.deviceID = c.link() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newConsole(t)
			tc.setup(c)
			psk := newKey(t)
			_, err := claim(context.Background(), c.link(), c.pin.String(), "home", newKey(t), psk, make([]byte, 32))
			wantCode(t, err, tc.code)
			if !isZero(psk) || strings.Contains(err.Error(), c.token) {
				t.Fatal("failed claim retained key output or leaked its token")
			}
		})
	}
}

func TestValidateProfileWithoutStarting(t *testing.T) {
	if err := ValidateProfile(profileJSON(t, nil)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"{}", `{"private_key":"do-not-echo"}`, "lazywolf://claim?token-do-not-echo"} {
		err := ValidateProfile(bad)
		wantCode(t, err, CodeProfile)
		if strings.Contains(err.Error(), "do-not-echo") {
			t.Fatal("profile validation echoed input")
		}
	}
}

// TestDependencies: the binding builds for Android from the module's
// go.sum (-mod=readonly) without gVisor, Windows APIs or the Windows
// client's packages (DPAPI store, client, console).

func TestClaimRelayOnly(t *testing.T) {
	c := newConsole(t)
	c.relayOnly = true
	c.catalogVersion = 1
	c.deviceID = "dev_0123456789abcdef"
	address := c.srv.Listener.Addr().String()
	sec := make([]byte, 32)
	rand.Read(sec)
	c.relay = map[string]string{"url": address, "spki_sha256": c.pin.String(), "secret": hex.EncodeToString(sec)}
	code, err := claimuri.Build(c.link(), c.pin.String())
	if err != nil {
		t.Fatal(err)
	}
	priv := make([]byte, 32)
	rand.Read(priv)
	outSecret := make([]byte, 32)
	out, err := claim(t.Context(), code, "", "home", priv, make([]byte, 32), outSecret)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parseProfile(out)
	if err != nil || p.Path != "relay-tls" || p.RelayURL != address || !slices.Equal(p.Endpoints, []string{"relay://" + address}) || p.ConsoleOrigin != c.srv.URL || !slices.Equal(outSecret, sec) || strings.Contains(out, hex.EncodeToString(sec)) {
		t.Fatal("mobile failed to retain only the pinned relay and separate device secret")
	}
}

func TestClaimRelay(t *testing.T) {
	c := newConsole(t)
	sec := make([]byte, 32)
	for i := range sec {
		sec[i] = byte(i + 1)
	}
	spki := strings.Repeat("ab", 32)
	c.relay = map[string]string{
		"url":         "203.0.113.9:9443",
		"spki_sha256": spki,
		"secret":      hex.EncodeToString(sec),
	}
	code, err := claimuri.Build(c.link(), c.pin.String())
	if err != nil {
		t.Fatal(err)
	}
	priv := make([]byte, 32)
	rand.Read(priv)
	psk := make([]byte, 32)
	relayOut := make([]byte, 32)
	out, err := claim(context.Background(), code, "", "home", priv, psk, relayOut)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, hex.EncodeToString(sec)) {
		t.Fatal("relay secret leaked into profile JSON")
	}
	p, err := parseProfile(out)
	if err != nil {
		t.Fatal(err)
	}
	if p.RelayURL != "203.0.113.9:9443" || p.RelaySPKISHA256 != spki {
		t.Fatalf("relay fields %+v %+v", p.RelayURL, p.RelaySPKISHA256)
	}
	if hex.EncodeToString(relayOut) != hex.EncodeToString(sec) {
		t.Fatalf("relayOut %x", relayOut)
	}
	kept := false
	for _, e := range p.Endpoints {
		if e == "relay://203.0.113.9:9443" {
			kept = true
		}
	}
	if !kept {
		t.Fatalf("relay endpoint dropped: %v", p.Endpoints)
	}
}

func TestDependencies(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		if gobin, err = exec.LookPath(filepath.Join(runtime.GOROOT(), "bin", "go")); err != nil {
			t.Skip("go tool not available")
		}
	}
	cmd := exec.Command(gobin, "list", "-deps", "-f", "{{.ImportPath}}", ".")
	cmd.Env = append(os.Environ(), "GO111MODULE=on", "CGO_ENABLED=0", "GOOS=android", "GOARCH=arm64", "GOFLAGS=-mod=readonly")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, out)
	}
	deps := strings.Fields(string(out))
	allowed := []string{"lazywolf/mobile/lwmobile", "lazywolf/internal/tunnel", "lazywolf/internal/keys", "lazywolf/internal/wglog",
		"lazywolf/internal/endpoint", "lazywolf/internal/claimclient", "lazywolf/internal/claimuri", "lazywolf/internal/tlspin",
		"lazywolf/internal/version", "lazywolf/internal/devicecatalog", "lazywolf/internal/profilecheck",
		"lazywolf/internal/relay", "lazywolf/internal/wgnet", "lazywolf/internal/ota"}
	if len(deps) < 10 {
		t.Fatalf("suspiciously few deps %v", deps)
	}
	for _, d := range deps {
		switch {
		case strings.HasPrefix(d, "gvisor.dev/"), strings.HasPrefix(d, "golang.org/x/sys/windows"):
			t.Errorf("depends on %s", d)
		case strings.HasPrefix(d, "lazywolf/") && !slices.Contains(allowed, d):
			t.Errorf("depends on %s (allowed: %v)", d, allowed)
		}
	}
}

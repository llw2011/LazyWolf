package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/auth"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/console"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
	"lazywolf/internal/tlspin"
)

const consolePW = "console cli test passphrase"

type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncBuf) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, f+"\n", a...)
}

func (l *syncBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type consoleTS struct {
	st   *store.Store
	ts   *httptest.Server
	pin  tlspin.Pin
	logs *syncBuf
	reqs atomic.Int64
}

// newConsoleTS is a real console.Server behind httptest TLS, with an admin
// password, the endpoint set (claims work) and services ssh and rdp.
func newConsoleTS(t *testing.T, cert ...tls.Certificate) *consoleTS {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h, err := auth.Hash([]byte(consolePW), cheap)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAdminPasswordHash(h); err != nil {
		t.Fatal(err)
	}
	set := st.Settings()
	set.Endpoint = "vpn.example.com:51888"
	if err := st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	for _, s := range []store.Service{
		{Name: "ssh", Port: 22, Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: 22},
		{Name: "rdp", Port: 3389, Proto: store.TCP, TargetHost: "192.168.210.5", TargetPort: 3389},
	} {
		if _, err := st.AddService(s); err != nil {
			t.Fatal(err)
		}
	}
	c := &consoleTS{st: st, logs: &syncBuf{}}
	var srv atomic.Pointer[console.Server]
	c.ts = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.reqs.Add(1)
		srv.Load().Handler().ServeHTTP(w, r)
	}))
	if len(cert) > 0 {
		c.ts.TLS = &tls.Config{Certificates: cert}
	}
	c.ts.StartTLS()
	t.Cleanup(c.ts.Close)
	c.pin = tlspin.Of(c.ts.Certificate())
	s, err := console.New(console.Config{
		Store: st, Hosts: []string{c.ts.Listener.Addr().String()}, Logf: c.logs.logf,
		TLS: true, TLSInfo: &console.TLSInfo{SPKISHA256: c.pin.String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Store(s)
	t.Cleanup(func() {
		if strings.Contains(c.logs.String(), consolePW) {
			t.Error("password in the console log")
		}
	})
	return c
}

// run invokes the CLI with the password on "stdin" and checks it never
// reaches the output.
func (c *consoleTS) run(t *testing.T, pw string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	args = append(args, "-url", c.ts.URL, "-tls-spki-sha256", c.pin.String())
	code := runConsole(args, lines(false, pw), &out, &errb)
	if pw != "" && strings.Contains(out.String()+errb.String(), pw) {
		t.Fatalf("%v: password in the output", args)
	}
	return code, out.String(), errb.String()
}

func TestConsoleCLIUsage(t *testing.T) {
	c := newConsoleTS(t)
	for _, args := range [][]string{
		nil, {"help"}, {"device"}, {"claim"}, {"bogus"}, {"device", "bogus"},
		{"device", "delete"}, {"device", "revoke", "a", "b"}, {"devices", "extra"},
		{"claim", "new"}, {"claim", "new", "-name", "a", "-device", "b"},
		{"claim", "new", "-device", "old", "-purpose", "home"}, {"claim", "new", "-name", "new", "-purpose", "legacy"},
		{"claim", "new", "-name", "a", "-qr-host", "h"},
		{"devices", "-url", "http://192.168.1.5:7660"},
		{"devices", "-url", "ftp://127.0.0.1:7660"},
		{"devices", "-url", "https://127.0.0.1:7660/api"},
		{"devices", "-url", "https://u:p@127.0.0.1:7660"},
		{"devices", "-tls-spki-sha256", "abc"},
		{"devices", "-data", t.TempDir()}, // no local certificate: needs the pin
	} {
		var out, errb bytes.Buffer
		read := func(string) ([]byte, bool, error) { t.Fatalf("%v read a password", args); return nil, false, nil }
		if code := runConsole(args, read, &out, &errb); code != 2 || out.Len() != 0 || errb.Len() == 0 {
			t.Errorf("%v: exit %d, out %q, err %q", args, code, out.String(), errb.String())
		}
	}
	// A claim link or code pasted as the pin: refused without repeating it.
	tok := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde"
	pasted := "https://192.168.210.188:7660/claim/" + tok
	for _, p := range []string{pasted, mustClaimURI(t, pasted, c.pin.String())} {
		var out, errb bytes.Buffer
		read := func(string) ([]byte, bool, error) { t.Fatal("read a password"); return nil, false, nil }
		code := runConsole([]string{"devices", "-url", c.ts.URL, "-tls-spki-sha256", p}, read, &out, &errb)
		if e := errb.String(); code != 2 || !strings.Contains(e, "-tls-spki-sha256: tlspin: this is a claim link or claim code, not a pin") || strings.Contains(e, tok) || strings.Contains(e, tok[:12]) || strings.Contains(e, "192.168.210.188") {
			t.Errorf("pasted pin: exit %d err %q", code, e)
		}
	}
	var out, errb bytes.Buffer
	runConsole([]string{"devices", "-data", t.TempDir()}, nil, &out, &errb)
	if !strings.Contains(errb.String(), "needs -tls-spki-sha256") {
		t.Errorf("no-pin message: %s", errb.String())
	}
	if c.reqs.Load() != 0 {
		t.Fatalf("usage errors reached the server: %d requests", c.reqs.Load())
	}
}

func TestConsoleCLIRefusals(t *testing.T) {
	c := newConsoleTS(t)
	// Wrong pin: the TLS handshake fails before any HTTP request.
	var out, errb bytes.Buffer
	other := strings.Repeat("ab", 32)
	code := runConsole([]string{"devices", "-url", c.ts.URL, "-tls-spki-sha256", other}, lines(false, consolePW), &out, &errb)
	if code != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "sign-in failed") || c.reqs.Load() != 0 {
		t.Fatalf("wrong pin: exit %d out %q err %q reqs %d", code, out.String(), errb.String(), c.reqs.Load())
	}
	if strings.Contains(errb.String(), consolePW) {
		t.Fatal("password in the output")
	}
	// Plain http:// to the TLS listener does not fall back.
	out.Reset()
	errb.Reset()
	code = runConsole([]string{"devices", "-url", strings.Replace(c.ts.URL, "https://", "http://", 1)}, lines(false, consolePW), &out, &errb)
	if code != 1 || !strings.Contains(errb.String(), "sign-in failed") || strings.Contains(errb.String(), consolePW) {
		t.Fatalf("http to https listener: %d %s", code, errb.String())
	}
	// Wrong password, empty password, unreadable stdin.
	if code, out, errs := c.run(t, "not the password", "devices"); code != 1 || out != "" || !strings.Contains(errs, "wrong password") {
		t.Fatalf("wrong password: %d %q %q", code, out, errs)
	}
	if code, _, errs := c.run(t, "", "devices"); code != 1 || !strings.Contains(errs, "empty password") {
		t.Fatalf("empty password: %d %q", code, errs)
	}
	var o2, e2 bytes.Buffer
	if code := runConsole([]string{"devices", "-url", c.ts.URL, "-tls-spki-sha256", c.pin.String()}, lines(false), &o2, &e2); code != 1 || !strings.Contains(e2.String(), "reading the password") {
		t.Fatalf("no stdin: %d %q", code, e2.String())
	}
}

func TestConsoleCLI(t *testing.T) {
	c := newConsoleTS(t)
	ok := func(args ...string) string {
		t.Helper()
		code, out, errs := c.run(t, consolePW, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, errs)
		}
		return out
	}
	fail := func(want string, args ...string) {
		t.Helper()
		code, out, errs := c.run(t, consolePW, args...)
		if code != 1 || out != "" || !strings.Contains(errs, want) {
			t.Fatalf("%v: exit %d out %q err %q, want %q", args, code, out, errs, want)
		}
	}

	if out := ok("services"); !strings.Contains(out, "ssh") || !strings.Contains(out, ":22/tcp") || !strings.Contains(out, "192.168.210.5:3389") {
		t.Fatalf("services:\n%s", out)
	}
	// An unknown service is refused before anything is created.
	fail("no service", "claim", "new", "-name", "lab", "-grant", "ssh,nope")
	if len(c.st.Devices()) != 0 {
		t.Fatal("a refused claim new added a device")
	}

	out := ok("claim", "new", "-grant", "SSH", "-name", "lab", "-grant", "rdp,ssh")
	ds := c.st.Devices()
	if len(ds) != 1 || ds[0].Name != "lab" || ds[0].Status != store.StatusPending || len(c.st.Grants()) != 2 {
		t.Fatalf("claim new state: %+v grants %v", ds, c.st.Grants())
	}
	lab := ds[0]
	link := regexp.MustCompile(`https://\S+/claim/\S+`).FindString(out)
	if link == "" || !strings.Contains(out, "console TLS pin (SPKI SHA-256): "+c.pin.String()) ||
		!strings.Contains(out, "lazywolf client claim "+link+" -tls-spki-sha256 "+c.pin.String()+" -name lab") ||
		!strings.Contains(out, "\n  or with the claim code (pin included): lazywolf client claim \""+mustClaimURI(t, link, c.pin.String())+"\" -name lab   (host "+strings.SplitN(strings.TrimPrefix(link, "https://"), "/", 2)[0]+")\n") ||
		!strings.Contains(out, lab.ID) || !strings.Contains(out, "ssh (") || !strings.Contains(out, "rdp (") {
		t.Fatalf("claim new output:\n%s", out)
	}

	// A pending device whose name is no valid profile name: a second
	// link via -device, with a placeholder profile in the hint.
	phone, err := c.st.AddDevice("Phone One")
	if err != nil {
		t.Fatal(err)
	}
	if out := ok("claim", "new", "-device", phone.ID); !strings.Contains(out, "-name <profile>") || !strings.Contains(out, "granted: none added") {
		t.Fatalf("claim new -device:\n%s", out)
	}
	fail("no device", "claim", "new", "-device", "dev_none")

	// An active device with a key: the listing never shows the key.
	act, err := c.st.AddDevice("desk")
	if err != nil {
		t.Fatal(err)
	}
	const key = "pZ3n4uPBcKoNnBzKWeN3mKiWQh3b1RVm7Ot2kElWOVk="
	if err := c.st.ActivateDevice(act.ID, key); err != nil {
		t.Fatal(err)
	}
	fail("only a pending device", "claim", "new", "-device", act.ID) // only pending devices get links
	out = ok("devices")
	if !strings.Contains(out, lab.ID) || !strings.Contains(out, "pending") || !strings.Contains(out, "Phone One") ||
		!strings.Contains(out, "active") || !strings.Contains(out, act.TunnelIP.Addr().String()) || strings.Contains(out, key) || strings.Contains(out, "/32") {
		t.Fatalf("devices:\n%s", out)
	}
	if out := ok("grants"); strings.Count(out, lab.ID) != 2 || !strings.Contains(out, "rdp") {
		t.Fatalf("grants:\n%s", out)
	}

	// Delete: revoked devices only; flags after the argument work too.
	fail("not_revoked", "device", "delete", act.ID)
	fail("not_found", "device", "revoke", "dev_none")
	if out := ok("device", "revoke", act.ID); !strings.Contains(out, `"desk"`) || !strings.Contains(out, "revoked") {
		t.Fatalf("revoke: %s", out)
	}
	if out := ok("device", "delete", act.ID); !strings.Contains(out, "deleted") {
		t.Fatalf("delete: %s", out)
	}
	if code, _, errs := c.run(t, consolePW, "device", "delete", act.ID); code != 1 || !strings.Contains(errs, "not_found") {
		t.Fatalf("second delete: %d %s", code, errs)
	}
	if len(c.st.Devices()) != 2 || len(c.st.DeletedDevices()) != 1 || c.st.DeletedDevices()[0].PublicKey != key {
		t.Fatalf("after delete: %+v / %+v", c.st.Devices(), c.st.DeletedDevices())
	}

	// claim new failing after the device was added rolls it back.
	set := c.st.Settings()
	set.Endpoint = ""
	if err := c.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	code, _, errs := c.run(t, consolePW, "claim", "new", "-name", "rollback", "-grant", "ssh")
	if code != 1 || !strings.Contains(errs, "opening the claim link") || !strings.Contains(errs, "revoked and deleted again") {
		t.Fatalf("rollback: %d %s", code, errs)
	}
	for _, d := range c.st.Devices() {
		if d.Name == "rollback" {
			t.Fatal("rolled-back device still present")
		}
	}

	// Every successful sign-in was signed out again.
	l := c.logs.String()
	if in, outs := strings.Count(l, "logged in"), strings.Count(l, "logged out"); in == 0 || in != outs {
		t.Fatalf("sessions: %d sign-ins, %d sign-outs\n%s", in, outs, l)
	}
}

// claim new prints the lazywolf://claim URI (link + pin) and with -qr
// writes it as a PNG: a new file only, on the chosen link host.
func TestConsoleCLIClaimQR(t *testing.T) {
	c := newConsoleTS(t)
	dir := t.TempDir()
	png := filepath.Join(dir, "sub", "claim.png")
	code, out, errs := c.run(t, consolePW, "claim", "new", "-name", "qrlab", "-qr", png)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	link := regexp.MustCompile(`https://\S+/claim/\S+`).FindString(out)
	uri := regexp.MustCompile(`lazywolf://claim\?[^\s"]+`).FindString(out)
	p, err := claimuri.Parse(uri)
	if err != nil || p.URL != link || p.SPKI != c.pin.String() {
		t.Fatalf("claim URI %q: %+v %v\n%s", uri, p, err, out)
	}
	// httptest listens on 127.0.0.1: a phone could not reach it.
	if !strings.Contains(out, "warning: "+c.ts.Listener.Addr().String()+" is this PC only") || !strings.Contains(out, "written to "+png) {
		t.Fatalf("output:\n%s", out)
	}
	got, err := os.ReadFile(png)
	if err != nil {
		t.Fatal(err)
	}
	want, err := console.DefaultQR.EncodePNG([]byte(uri))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("PNG is not the QR code of the URI (%v)", err)
	}
	// It holds the token: owner-only, not the temp folder's inherited ACL.
	if ok, detail, err := paths.CheckRestricted(png); err != nil || !ok {
		t.Fatalf("PNG access: %v %s", err, detail)
	}

	// An existing file is refused before anything is created.
	n := len(c.st.Devices())
	if code, _, errs := c.run(t, consolePW, "claim", "new", "-name", "qrlab2", "-qr", png); code != 2 || !strings.Contains(errs, "the file exists") {
		t.Fatalf("existing -qr file: %d %s", code, errs)
	}
	if len(c.st.Devices()) != n {
		t.Fatal("a refused -qr added a device")
	}
	// -qr-host picks the link; an unknown host fails after the link was
	// printed (it stays valid) and writes nothing.
	png2 := filepath.Join(dir, "two.png")
	code, out, errs = c.run(t, consolePW, "claim", "new", "-name", "qrlab3", "-qr", png2, "-qr-host", "wolf.lan")
	if code != 1 || !strings.Contains(out, "lazywolf://claim?") || !strings.Contains(errs, `-qr-host "wolf.lan": no link on that host`) {
		t.Fatalf("unknown -qr-host: %d\n%s\n%s", code, out, errs)
	}
	if _, err := os.Stat(png2); !os.IsNotExist(err) {
		t.Fatal("unknown -qr-host wrote a file")
	}
	if code, out, errs := c.run(t, consolePW, "claim", "new", "-name", "qrlab4", "-qr", png2, "-qr-host", "127.0.0.1"); code != 0 || !strings.Contains(out, "written to") {
		t.Fatalf("-qr-host 127.0.0.1: %d %s %s", code, out, errs)
	}
}

// Without -tls-spki-sha256 the pin comes from the data dir's console
// certificate (on the LazyWolf PC), and a foreign certificate is refused.
func TestConsoleCLILocalPin(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the console key is sealed with DPAPI")
	}
	dir := t.TempDir()
	r, err := tlscert.Ensure(dir, []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c := newConsoleTS(t, r.Cert)
	var out, errb bytes.Buffer
	if code := runConsole([]string{"devices", "-url", c.ts.URL, "-data", dir}, lines(false, consolePW), &out, &errb); code != 0 ||
		!strings.Contains(errb.String(), "console TLS pin "+r.Pin.String()+" (local certificate in ") || !strings.Contains(out.String(), "ID") {
		t.Fatalf("local pin: %d out %q err %q", code, out.String(), errb.String())
	}
	other := newConsoleTS(t) // httptest's own certificate
	out.Reset()
	errb.Reset()
	if code := runConsole([]string{"devices", "-url", other.ts.URL, "-data", dir}, lines(false, consolePW), &out, &errb); code != 1 || other.reqs.Load() != 0 {
		t.Fatalf("foreign certificate: %d err %q", code, errb.String())
	}
}

func TestIsLocalHost(t *testing.T) {
	saved := localAddrs
	t.Cleanup(func() { localAddrs = saved })
	localAddrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("2001:db8::7")}, nil
	}
	for h, want := range map[string]bool{
		"127.0.0.1": true, "127.5.5.5": true, "::1": true, "localhost": true, "LocalHost": true,
		"192.0.2.7": true, "::ffff:192.0.2.7": true, "fe80::1%eth1": true, "2001:db8::7": true,
		"192.0.2.8": false, "0.0.0.0": false, "::": false, "2001:db8::8": false,
		"homepc": false, "example.com": false, "": false,
	} {
		if got := isLocalHost(h); got != want {
			t.Errorf("isLocalHost(%q) = %v, want %v", h, got, want)
		}
	}
	localAddrs = func() ([]netip.Addr, error) { return nil, errors.New("no interfaces") }
	if isLocalHost("192.0.2.7") || !isLocalHost("127.0.0.1") {
		t.Error("interface listing failure must count IP literals as remote")
	}
	// The real interface list works and holds no unmapped duplicates.
	localAddrs = saved
	as, err := localAddrs()
	if err != nil || len(as) == 0 {
		t.Fatalf("interface addresses: %v %v", as, err)
	}
	for _, a := range as {
		if a.Is4In6() || !isLocalHost(a.WithZone("").String()) {
			t.Errorf("own address %s not local", a)
		}
	}
}

// Without -tls-spki-sha256, a console that is not this machine is refused
// before the data dir, the password prompt or any connection.
func TestConsoleCLIRemoteNeedsPin(t *testing.T) {
	c := newConsoleTS(t)
	saved := localAddrs
	t.Cleanup(func() { localAddrs = saved })
	localAddrs = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil }
	noPrompt := func(string) ([]byte, bool, error) {
		t.Fatal("password read for a refused console")
		return nil, false, nil
	}
	missing := filepath.Join(t.TempDir(), "nothing")
	for _, u := range []string{"https://192.0.2.8:7660", "https://[2001:db8::8]:7660", "https://homepc:7660", "https://0.0.0.0:7660"} {
		var out, errb bytes.Buffer
		code := runConsole([]string{"devices", "-url", u, "-data", missing}, noPrompt, &out, &errb)
		if code != 2 || out.Len() != 0 || !strings.Contains(errb.String(), "remote console: pass -tls-spki-sha256 (get it with `lazywolf tls pin` on that machine)") {
			t.Fatalf("%s: %d out %q err %q", u, code, out.String(), errb.String())
		}
	}
	// An own interface address may use the local pin: it gets as far as
	// the data dir (empty here), still without a prompt or a connection.
	var out, errb bytes.Buffer
	if code := runConsole([]string{"devices", "-url", "https://192.0.2.7:7660", "-data", t.TempDir()}, noPrompt, &out, &errb); code != 2 ||
		!strings.Contains(errb.String(), "no readable console certificate") || strings.Contains(errb.String(), "remote console") {
		t.Fatalf("own address: %d err %q", code, errb.String())
	}
	// With the pin given, a remote host is allowed (here: the test console,
	// reached through 127.0.0.1, pinned explicitly).
	if code, _, errb := c.run(t, consolePW, "devices"); code != 0 {
		t.Fatalf("explicit pin: %d %q", code, errb)
	}
	if n := c.reqs.Load(); n != 3 { // login, devices, logout
		t.Fatalf("%d requests, want 3", n)
	}
}

func TestLoginBody(t *testing.T) {
	for _, pw := range []string{"plain", `q"uote\back`, "ctl\x01\x1f\x7f\ttab", "ünïcødé 密码"} {
		b, err := loginBody([]byte(pw))
		var v struct{ Password string }
		if err != nil || json.Unmarshal(b, &v) != nil || v.Password != pw || cap(b) < len(b) {
			t.Fatalf("%q: %s %v -> %q", pw, b, err, v.Password)
		}
		if len(b) > len(`{"password":""}`)+6*len(pw) {
			t.Fatalf("%q: buffer grew", pw)
		}
	}
	if _, err := loginBody([]byte{0xff, 'a'}); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}

func mustClaimURI(t *testing.T, link, pin string) string {
	t.Helper()
	uri, err := claimuri.Build(link, pin)
	if err != nil {
		t.Fatal(err)
	}
	return uri
}
func TestConsoleCLIInvitationPurpose(t *testing.T) {
	c := newConsoleTS(t)
	set := c.st.Settings()
	set.ConnectPath = store.ConnectPathEnhanced
	if err := c.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := c.run(t, consolePW, "claim", "new", "-name", "work", "-purpose", "office"); code != 0 {
		t.Fatal("unable to issue office invite")
	}
	if ds := c.st.Devices(); len(ds) != 1 || ds[0].Purpose != "office" {
		t.Fatal("new office invitation was not bound")
	}
	if code, out, _ := c.run(t, consolePW, "devices"); code != 0 || !strings.Contains(out, "office") {
		t.Fatal("missing purpose in devices")
	}
}

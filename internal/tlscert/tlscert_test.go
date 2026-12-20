package tlscert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/secret"
	"lazywolf/internal/tlspin"
)

func TestMain(m *testing.M) {
	if !secret.Supported() { // stand-in so the logic is tested off Windows
		seal = func(p []byte, l string) ([]byte, error) { return append([]byte("sealed:"+l+":"), p...), nil }
		unseal = func(b []byte, l string) ([]byte, error) {
			pre := []byte("sealed:" + l + ":")
			if !bytes.HasPrefix(b, pre) {
				return nil, errors.New("bad blob")
			}
			return bytes.Clone(b[len(pre):]), nil
		}
	}
	os.Exit(m.Run())
}

var now = time.Date(2026, 10, 25, 4, 0, 0, 0, time.UTC)

var hosts = []string{"127.0.0.1:7660", "localhost:7660", "[::1]:7660", "192.168.1.20:7660", "[fe80::1]:7660", "Wolf.lan"}

func TestGenerateReuse(t *testing.T) {
	dir := t.TempDir()
	r1, err := Ensure(dir, hosts, now)
	if err != nil {
		t.Fatal(err)
	}
	if !r1.Generated || len(r1.Fingerprint) != 95 || !r1.NotAfter.Equal(now.Add(Validity)) || r1.Previous != "" {
		t.Fatalf("first: generated=%v fp=%q notAfter=%v", r1.Generated, r1.Fingerprint, r1.NotAfter)
	}
	leaf := r1.Cert.Leaf
	if !r1.NewKey || r1.Pin != tlspin.Of(leaf) || r1.Pin.IsZero() || !r1.PreviousPin.IsZero() {
		t.Fatalf("first: newKey=%v pin=%s", r1.NewKey, r1.Pin)
	}
	if strings.Join(leaf.DNSNames, ",") != "localhost,wolf.lan" || len(leaf.IPAddresses) != 3 || leaf.IsCA ||
		leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("SANs %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
	// Reused with a stable fingerprint, also later and with a subset of hosts.
	for _, tc := range []struct {
		hosts []string
		at    time.Time
	}{{hosts, now}, {hosts[:2], now.Add(300 * 24 * time.Hour)}} {
		r, err := Ensure(dir, tc.hosts, tc.at)
		if err != nil || r.Generated || r.Fingerprint != r1.Fingerprint || r.Pin != r1.Pin {
			t.Fatalf("reuse: generated=%v same=%v err=%v", r.Generated, r.Fingerprint == r1.Fingerprint, err)
		}
	}
	in := Inspect(dir)
	if !in.Present || in.Err != nil || in.KeyErr != nil || in.Fingerprint != r1.Fingerprint || in.Pin != r1.Pin {
		t.Fatalf("Inspect %+v", in)
	}
	// The key is sealed: no plaintext key (PEM or the PKCS#8 DER) on disk.
	files, _ := os.ReadDir(dir)
	if len(files) != 2 {
		t.Fatalf("%d files in the data dir", len(files))
	}
	der, _ := x509.MarshalPKCS8PrivateKey(r1.Cert.PrivateKey)
	for _, f := range files {
		data, _ := os.ReadFile(filepath.Join(dir, f.Name()))
		if bytes.Contains(data, []byte("PRIVATE KEY")) || (secret.Supported() && bytes.Contains(data, der[len(der)-32:])) {
			t.Fatalf("%s holds the private key in the clear", f.Name())
		}
	}
}

func TestRegenerate(t *testing.T) {
	dir := t.TempDir()
	r1, err := Ensure(dir, hosts, now)
	if err != nil {
		t.Fatal(err)
	}
	// Another certificate whose key is not the stored one (as after a
	// crash between the key and certificate writes).
	otherCert := func() {
		o, err := Ensure(t.TempDir(), hosts, now)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, CertFile), pemCert(o.Cert.Leaf.Raw), 0o600)
	}
	cases := []struct {
		name   string
		prep   func()
		hosts  []string
		at     time.Time
		why    string
		newKey bool // a new key (new pin); otherwise the stored key is kept
	}{
		{"new LAN IP", nil, append(hosts, "10.0.0.9"), now, "does not cover address 10.0.0.9", false},
		{"new name", nil, append(hosts, "wolf.example"), now, "host name", false},
		{"near expiry", nil, hosts, now.Add(Validity - 29*24*time.Hour), "expires", false},
		{"not valid yet", nil, hosts, now.Add(-24 * time.Hour), "not valid yet", false},
		{"key gone", func() { os.Remove(filepath.Join(dir, KeyFile)) }, hosts, now, "missing", true},
		{"key garbage", func() { os.WriteFile(filepath.Join(dir, KeyFile), []byte("x"), 0o600) }, hosts, now, "decrypted", true},
		{"cert garbage", func() { os.WriteFile(filepath.Join(dir, CertFile), []byte("x"), 0o600) }, hosts, now, "PEM", false},
		{"cert of another key", otherCert, hosts, now, "does not match", false},
	}
	prev, pin := r1.Fingerprint, r1.Pin
	for _, c := range cases {
		if c.prep != nil {
			c.prep()
		}
		keyBefore, _ := os.ReadFile(filepath.Join(dir, KeyFile))
		r, err := Ensure(dir, c.hosts, c.at)
		if err != nil || !r.Generated || r.Fingerprint == prev || !strings.Contains(r.Reason, c.why) {
			t.Fatalf("%s: generated=%v reason=%q err=%v", c.name, r.Generated, r.Reason, err)
		}
		keyAfter, _ := os.ReadFile(filepath.Join(dir, KeyFile))
		if r.NewKey != c.newKey || (r.Pin == pin) == c.newKey || r.Pin != tlspin.Of(r.Cert.Leaf) {
			t.Fatalf("%s: newKey=%v pin %s -> %s", c.name, r.NewKey, pin, r.Pin)
		}
		if !c.newKey && !bytes.Equal(keyBefore, keyAfter) {
			t.Fatalf("%s: key file rewritten on a renewal", c.name)
		}
		// Only the existing-but-unusable key is set aside; a missing one is not.
		wantBak, nBak := c.name == "key garbage", len(backups(t, dir))
		if (r.KeyBackup != "") != wantBak || (r.KeyProblem != "") != wantBak || (nBak == 1) != wantBak || nBak > 1 {
			t.Fatalf("%s: backup %q problem %q files %v", c.name, r.KeyBackup, r.KeyProblem, backups(t, dir))
		}
		if c.name == "key garbage" {
			os.Remove(r.KeyBackup)
		}
		if in := Inspect(dir); in.Pin != r.Pin || in.KeyErr != nil {
			t.Fatalf("%s: Inspect %+v", c.name, in)
		}
		wantPrevPin := pin
		switch c.name {
		case "cert garbage":
			wantPrevPin = tlspin.Pin{}
		case "cert of another key":
			wantPrevPin = r.PreviousPin // the foreign certificate's
			if wantPrevPin == pin || wantPrevPin.IsZero() {
				t.Fatalf("%s: previous pin %s", c.name, wantPrevPin)
			}
		}
		if r.PreviousPin != wantPrevPin {
			t.Fatalf("%s: previous pin %s, want %s", c.name, r.PreviousPin, wantPrevPin)
		}
		pin = r.Pin
		// The replaced certificate's fingerprint, unless it was unreadable.
		wantPrev := prev
		switch c.name {
		case "cert garbage":
			wantPrev = ""
		case "cert of another key":
			wantPrev = r.Previous
		}
		if r.Previous != wantPrev {
			t.Fatalf("%s: previous %q, want %q", c.name, r.Previous, wantPrev)
		}
		prev = r.Fingerprint
	}
}

// A real handshake on loopback with the generated certificate pinned.
func TestHandshake(t *testing.T) {
	r, err := Ensure(t.TempDir(), hosts, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{r.Cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			io.WriteString(c, "ok")
			c.Close()
		}
	}()
	pool := x509.NewCertPool()
	pool.AddCert(r.Cert.Leaf)
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b, _ := io.ReadAll(c)
	if string(b) != "ok" || Fingerprint(c.ConnectionState().PeerCertificates[0].Raw) != r.Fingerprint {
		t.Fatal("handshake")
	}
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func backups(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, KeyBackupPrefix+"*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func readOrNil(p string) []byte { b, _ := os.ReadFile(p); return b }

// A key file this account cannot decrypt (LazyWolf started under another
// account) is renamed aside, byte for byte, before a new key is written;
// a second failure takes the next name; restoring the backup brings the
// old pin back.
func TestKeyUndecryptableBackedUp(t *testing.T) {
	dir := t.TempDir()
	r1, err := Ensure(dir, hosts, now)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, KeyFile)
	orig := readOrNil(keyPath)
	realUnseal := unseal
	unseal = func([]byte, string) ([]byte, error) {
		return nil, errors.New("DPAPI: key not valid for use in specified state")
	}
	defer func() { unseal = realUnseal }()

	base := filepath.Join(dir, KeyBackupPrefix+now.Local().Format("20060102-150405"))
	r2, err := Ensure(dir, hosts, now)
	if err != nil {
		t.Fatal(err)
	}
	if !r2.NewKey || r2.KeyBackup != base || !strings.Contains(r2.KeyProblem, "cannot be decrypted") ||
		r2.PreviousPin != r1.Pin || r2.Pin == r1.Pin || !bytes.Equal(readOrNil(base), orig) {
		t.Fatalf("first failure: %+v", r2)
	}
	second := readOrNil(keyPath)
	if len(second) == 0 || bytes.Equal(second, orig) {
		t.Fatal("no new key written")
	}
	// Still undecryptable (same second): the first backup is kept.
	r3, err := Ensure(dir, hosts, now)
	if err != nil {
		t.Fatal(err)
	}
	if r3.KeyBackup != base+"-2" || !bytes.Equal(readOrNil(base), orig) || !bytes.Equal(readOrNil(base+"-2"), second) || len(backups(t, dir)) != 2 {
		t.Fatalf("second failure: backup %q files %v", r3.KeyBackup, backups(t, dir))
	}
	// Back under the right account: put the first backup back.
	unseal = realUnseal
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(base, keyPath); err != nil {
		t.Fatal(err)
	}
	r4, err := Ensure(dir, hosts, now)
	if err != nil || r4.NewKey || r4.Pin != r1.Pin || r4.KeyBackup != "" || !strings.Contains(r4.Reason, "does not match") {
		t.Fatalf("restored: %+v err=%v", r4, err)
	}
}

// A key file that decrypts but holds no P-256 key is set aside the same way.
func TestKeyInvalidBackedUp(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, _ := x509.MarshalPKCS8PrivateKey(p384)
	for _, c := range []struct {
		name, why string
		der       []byte
	}{{"not a key", "does not hold a valid key", []byte("not a key")}, {"P-384", "P-256", p384DER}} {
		dir := t.TempDir()
		r1, err := Ensure(dir, hosts, now)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := seal(c.der, keyLabel)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, KeyFile), blob, 0o600)
		r, err := Ensure(dir, hosts, now)
		if err != nil || !r.NewKey || !strings.Contains(r.KeyProblem, c.why) || r.PreviousPin != r1.Pin ||
			!bytes.Equal(readOrNil(r.KeyBackup), blob) || len(backups(t, dir)) != 1 || Inspect(dir).KeyErr != nil {
			t.Fatalf("%s: %+v err=%v", c.name, r, err)
		}
	}
}

// Any other read error (access denied, a directory in the way) stops
// Ensure without touching anything.
func TestKeyReadErrorChangesNothing(t *testing.T) {
	snapshot := func(dir string) map[string]string {
		m := map[string]string{}
		es, _ := os.ReadDir(dir)
		for _, e := range es {
			m[e.Name()] = string(readOrNil(filepath.Join(dir, e.Name())))
		}
		return m
	}
	for _, c := range []struct {
		name string
		prep func(dir string)
	}{
		{"access denied", func(string) {
			readFile = func(p string) ([]byte, error) {
				return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
			}
		}},
		{"directory", func(dir string) {
			os.Remove(filepath.Join(dir, KeyFile))
			os.Mkdir(filepath.Join(dir, KeyFile), 0o700)
		}},
	} {
		dir := t.TempDir()
		if _, err := Ensure(dir, hosts, now); err != nil {
			t.Fatal(err)
		}
		c.prep(dir)
		before := snapshot(dir)
		// A renewal is due too (new address), so only the key read stops it.
		_, err := Ensure(dir, append(hosts, "10.0.0.9"), now)
		readFile = os.ReadFile
		if err == nil || !strings.Contains(err.Error(), "cannot read "+KeyFile) || !strings.Contains(err.Error(), "not replacing it") {
			t.Fatalf("%s: err=%v", c.name, err)
		}
		if c.name == "access denied" && !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("%s: %v does not wrap the cause", c.name, err)
		}
		if after := snapshot(dir); fmt.Sprint(after) != fmt.Sprint(before) || len(backups(t, dir)) != 0 {
			t.Fatalf("%s: data dir changed: %v -> %v", c.name, before, after)
		}
	}
}

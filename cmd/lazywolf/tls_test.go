package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
	"lazywolf/internal/tlspin"
)

// TestConsoleTLS: run's TLS setup generates a certificate once, logs its
// fingerprint (a warning only when new), reuses it, and serves it on a
// loopback TLS listener.
func TestConsoleTLS(t *testing.T) {
	dir := t.TempDir()
	hosts := []string{"localhost", "127.0.0.1"}
	now := time.Now()
	var logs []string
	logf := func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }

	cfg, res, err := consoleTLS(dir, hosts, now, logf)
	if err != nil {
		t.Fatal(err)
	}
	pin := res.Pin.String()
	if len(logs) != 2 || !strings.HasPrefix(logs[0], "WARN console: new self-signed TLS certificate (no certificate yet): SHA-256 fingerprint ") ||
		logs[1] != "console: TLS public key SHA-256 (SPKI pin) "+pin || len(pin) != 64 {
		t.Fatalf("first start logs: %q", logs)
	}
	fp1 := fingerprintIn(t, logs[0])
	logs = nil
	if _, _, err := consoleTLS(dir, hosts, now.Add(time.Hour), logf); err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 || !strings.HasPrefix(logs[0], "console: TLS certificate SHA-256 fingerprint "+fp1+" (expires ") ||
		logs[1] != "console: TLS public key SHA-256 (SPKI pin) "+pin {
		t.Fatalf("restart logs %q", logs)
	}
	first := logs[0]

	// Renewal (a new address to cover): reason, old -> new fingerprint,
	// same key and pin.
	logs = nil
	if _, _, err := consoleTLS(dir, append(hosts, "10.0.0.9"), now, logf); err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 || !strings.HasPrefix(logs[0], "WARN console: TLS certificate regenerated (the certificate does not cover address 10.0.0.9): SHA-256 fingerprint "+fp1+" -> ") ||
		logs[1] != "console: TLS public key SHA-256 (SPKI pin) "+pin+" (unchanged: certificate renewed on the same key)" {
		t.Fatalf("regeneration logs %q", logs)
	}
	if fp2 := fingerprintIn(t, logs[0]); fp2 == fp1 {
		t.Fatal("fingerprint unchanged")
	}
	all := append(logs, first)

	// A lost key: new key, a warning with old -> new pin.
	os.Remove(filepath.Join(dir, tlscert.KeyFile))
	logs = nil
	_, res2, err := consoleTLS(dir, hosts, now, logf)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 || logs[1] != "WARN console: new TLS key: TLS public key SHA-256 (SPKI pin) "+pin+" -> "+res2.Pin.String()+"; clients pinned to the old key must claim again" ||
		res2.Pin == res.Pin {
		t.Fatalf("new key logs %q", logs)
	}
	if b, _ := filepath.Glob(filepath.Join(dir, tlscert.KeyBackupPrefix+"*")); len(b) != 0 {
		t.Fatalf("a missing key left a backup: %v", b)
	}

	// A key this account cannot decrypt: doctor says what run will do; run
	// renames it aside and the warning names the backup and both pins.
	garbage := []byte("not a DPAPI blob")
	os.WriteFile(filepath.Join(dir, tlscert.KeyFile), garbage, 0o600)
	var doc bytes.Buffer
	doctorTLS(&doc, dir, true, now)
	if !strings.Contains(doc.String(), "cannot be decrypted by this Windows account; 'run -allow-lan' renames it to "+tlscert.KeyBackupPrefix) {
		t.Fatalf("doctor:\n%s", doc.String())
	}
	logs = nil
	_, res3, err := consoleTLS(dir, hosts, now, logf)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(res3.KeyBackup); !bytes.Equal(b, garbage) {
		t.Fatalf("backup %q holds %q", res3.KeyBackup, b)
	}
	want := "WARN console: " + tlscert.KeyFile + " cannot be decrypted by this Windows account: moved it to " + res3.KeyBackup +
		" and generated a new TLS key: TLS public key SHA-256 (SPKI pin) " + res2.Pin.String() + " (from the previous certificate; the old key itself is unreadable) -> " + res3.Pin.String()
	if len(logs) != 2 || !strings.HasPrefix(logs[1], want) || !strings.Contains(logs[1], "rename the backup back to "+tlscert.KeyFile) {
		t.Fatalf("unusable key logs %q", logs)
	}
	all = append(all, logs...)
	for _, l := range append(all, logs...) {
		if strings.Contains(l, "PRIVATE") {
			t.Fatalf("key material in log: %q", l)
		}
	}

	ln, err := tls.Listen("tcp4", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(3 * time.Second))
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	for _, version := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			client := tlspin.TLSConfig(res.Pin)
			client.MinVersion, client.MaxVersion = version, version
			if version == tls.VersionTLS12 {
				client.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
			}
			c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", ln.Addr().String(), client)
			if err != nil {
				if version < tls.VersionTLS12 && strings.Contains(err.Error(), "remote error: tls: protocol version not supported") {
					return
				}
				t.Fatal(err)
			}
			defer c.Close()
			state := c.ConnectionState()
			t.Logf("negotiated %s %s", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite))
			if version < tls.VersionTLS12 || state.Version != version {
				t.Fatalf("unexpected negotiation: %s", tls.VersionName(state.Version))
			}
			if version == tls.VersionTLS12 && state.CipherSuite != client.CipherSuites[0] {
				t.Fatalf("unexpected cipher: %s", tls.CipherSuiteName(state.CipherSuite))
			}
			sum := sha256.Sum256(state.PeerCertificates[0].Raw)
			fp := strings.ToUpper(hex.EncodeToString(sum[:]))
			if !strings.Contains(strings.ReplaceAll(strings.ToUpper(first), ":", ""), fp) {
				t.Fatalf("served cert fingerprint %s not in log %q", fp, first)
			}
			if tlspin.Of(state.PeerCertificates[0]) != res.Pin {
				t.Fatal("served pin differs from the logged pin")
			}
		})
	}
}

func TestDoctorConsoleTLS(t *testing.T) {
	dir := t.TempDir()
	r := store.Report{StatePresent: true, SecretsPresent: true, AdminPasswordSet: true, OpenClaims: 3}
	var b strings.Builder
	doctorConsole(&b, "127.0.0.1:7660", true, false, r, dir)
	out := b.String()
	for _, want := range []string{"https://127.0.0.1:7660", "TLS certificate: absent", "open device claims: 3"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor lacks %q:\n%s", want, out)
		}
	}
	_, res, err := consoleTLS(dir, []string{"localhost", "127.0.0.1"}, time.Now(), func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	b.Reset()
	doctorConsole(&b, "127.0.0.1:7660", true, false, r, dir)
	out = b.String()
	for _, want := range []string{"TLS certificate: SHA-256 " + res.Fingerprint, "TLS public key SHA-256 (SPKI pin): " + res.Pin.String(), "expires ", "localhost", "127.0.0.1"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "[warn]") || strings.Contains(out, "PRIVATE") {
		t.Errorf("unexpected doctor output:\n%s", out)
	}
	b.Reset()
	doctorConsole(&b, "127.0.0.1:7660", true, true, r, dir)
	if out := b.String(); !strings.Contains(out, "http://127.0.0.1:7660 (loopback only)") || !strings.Contains(out, "not used without -allow-lan") {
		t.Errorf("insecure-http doctor:\n%s", out)
	}
}

// fingerprintIn returns the last "AB:CD:..." SHA-256 fingerprint in a log line.
func fingerprintIn(t *testing.T, line string) string {
	t.Helper()
	fps := regexp.MustCompile(`[0-9A-F]{2}(?::[0-9A-F]{2}){31}`).FindAllString(line, -1)
	if len(fps) == 0 {
		t.Fatalf("no fingerprint in %q", line)
	}
	return fps[len(fps)-1]
}

// TestTLSPinCommand: 'tls pin' reads the pin from the data directory,
// matching what run logs and serves, without starting anything.
func TestTLSPinCommand(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if code := cmdTLS([]string{"pin", "-data", dir}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "no console TLS certificate") {
		t.Fatalf("empty dir: %d %q", code, errb.String())
	}
	_, res, err := consoleTLS(dir, []string{"localhost", "127.0.0.1"}, time.Now(), func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	files := func() string {
		es, _ := os.ReadDir(dir)
		var s []string
		for _, e := range es {
			i, _ := e.Info()
			s = append(s, fmt.Sprint(e.Name(), i.Size(), i.ModTime().UnixNano()))
		}
		return strings.Join(s, ";")
	}
	before := files()
	out.Reset()
	errb.Reset()
	if code := cmdTLS([]string{"pin", "-data", dir}, &out, &errb); code != 0 {
		t.Fatalf("pin: %d %q", code, errb.String())
	}
	pin := res.Pin.String()
	want := "TLS public key SHA-256 (SPKI pin): " + pin + "\nTLS certificate SHA-256 fingerprint: " + res.Fingerprint + "\n"
	if !strings.HasPrefix(out.String(), want) || !strings.Contains(out.String(), "-tls-spki-sha256 "+pin+"\n") ||
		strings.Contains(out.String(), "[warn]") || strings.Contains(out.String(), "PRIVATE") {
		t.Fatalf("pin output:\n%s", out.String())
	}
	out.Reset()
	if code := cmdTLS([]string{"pin", "-q", "-data", dir}, &out, &errb); code != 0 || out.String() != pin+"\n" {
		t.Fatalf("-q: %d %q", code, out.String())
	}
	if p, err := tlspin.Parse(strings.TrimSpace(out.String())); err != nil || p != res.Pin {
		t.Fatalf("-q output does not parse back: %v", err)
	}
	if files() != before {
		t.Fatal("tls pin changed the data directory")
	}
	if code := cmdTLS([]string{"fingerprint"}, &out, &errb); code != 2 {
		t.Fatalf("unknown subcommand: %d", code)
	}
}

package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteStatus(t *testing.T) {
	p, k := testProfile(t)
	f, _ := ParseForward("17861=10.66.67.2:80")
	if err := p.AddForward(f); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SecretsFile), []byte("sealed"), 0o600); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	WriteStatus(&b, dir, p, false)
	out := b.String()
	for _, want := range []string{
		"profile home", "state: not running", "tunnel address: 10.66.66.3/32  MTU 1412  DNS 10.66.66.1",
		"allowed IPs: 10.66.66.1/32, 10.66.67.0/24", "persistent keepalive: 25s",
		"  1. 192.168.210.188:51888", "  tcp 127.0.0.1:17861 -> 10.66.67.2:80",
		"secrets: private key and preshared key in secrets.dpapi, sealed with DPAPI (current user); never shown",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// No key of any kind is shown, not even the server public key.
	for _, secret := range []string{k.privB64, k.pskB64, k.srv.String(), mustPub(t, k.priv)} {
		if strings.Contains(out, secret) {
			t.Fatalf("status shows key material:\n%s", out)
		}
	}

	os.Remove(filepath.Join(dir, SecretsFile))
	p.Forwards, p.Endpoints = nil, nil
	b.Reset()
	WriteStatus(&b, dir, p, true)
	for _, want := range []string{"state: running", "MISSING", "endpoint add -name home", "forward add -name home"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}

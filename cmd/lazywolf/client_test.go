package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/client"
	"lazywolf/internal/keys"
	"lazywolf/internal/secret"
)

// TestClientCommands drives import -> endpoint/forward -> status -> remove
// through the CLI and checks no key ever reaches stdout/stderr.
func TestClientCommands(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	priv, _ := keys.NewPrivateKey()
	psk, _ := keys.NewPresharedKey()
	sp, _ := keys.NewPrivateKey()
	srv, _ := sp.PublicKey()
	privB64, pskB64 := string(priv.AppendBase64(nil)), string(psk.AppendBase64(nil))
	conf := "[Interface]\nPrivateKey = " + privB64 + "\nAddress = 10.66.66.3/32\n\n[Peer]\nPublicKey = " + srv.String() +
		"\nPresharedKey = " + pskB64 + "\nEndpoint = 192.168.210.188:51888\nAllowedIPs = 10.66.66.1/32, 10.66.67.0/24\n"
	tmp := t.TempDir()
	data := filepath.Join(tmp, "data")
	file := filepath.Join(tmp, "dev.conf")
	if err := os.WriteFile(file, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}

	var all bytes.Buffer
	run := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		code := runClient(append(args, "-data", data), &out, &errb)
		all.Write(out.Bytes())
		all.Write(errb.Bytes())
		if code != wantCode {
			t.Fatalf("%v: code %d, want %d\nstdout:\n%s\nstderr:\n%s", args, code, wantCode, out.String(), errb.String())
		}
		return out.String() + errb.String()
	}

	out := run(0, "import", file, "-name", "lw-test")
	if !strings.Contains(out, "imported") || !strings.Contains(out, "REMINDER") || !strings.Contains(out, "delete it") {
		t.Fatalf("import output:\n%s", out)
	}
	run(1, "import", "-name", "lw-test", file) // exists
	run(1, "status")                           // default profile "home" missing
	run(0, "endpoint", "add", "-name", "lw-test", "-first", "wolf.example:51888")
	if out := run(1, "endpoint", "add", "-name", "lw-test", "[fd00::1]:51888"); !strings.Contains(out, "客户端仅支持 IPv4") {
		t.Fatalf("IPv6 endpoint:\n%s", out)
	}
	run(2, "run", "-name", "lw-test", "-L", "bogus")
	run(2, "run", "-name", "lw-test", "-dns", "::1")
	run(2, "run", "-name", "lw-test", "extra")
	if out := run(1, "run", "-name", "lw-test", "-L", "17862=10.99.0.1:80"); !strings.Contains(out, "AllowedIPs") {
		t.Fatalf("run with a forward outside AllowedIPs:\n%s", out)
	}
	if out := run(0, "endpoint", "list", "-name", "lw-test"); !strings.HasPrefix(out, "1. wolf.example:51888\n2. 192.168.210.188:51888") {
		t.Fatalf("endpoint list:\n%s", out)
	}
	run(0, "forward", "add", "-name", "lw-test", "127.0.0.1:17861=10.66.67.2:80")
	run(1, "forward", "add", "-name", "lw-test", "192.168.1.5:17862=10.66.67.2:80")
	run(1, "forward", "add", "-name", "lw-test", "17862=10.99.0.1:80")
	if out := run(0, "forward", "list", "-name", "lw-test"); out != "tcp 127.0.0.1:17861 -> 10.66.67.2:80\n" {
		t.Fatalf("forward list:\n%s", out)
	}
	out = run(0, "status", "-name", "lw-test")
	for _, want := range []string{"state: not running", "1. wolf.example:51888", "tcp 127.0.0.1:17861 -> 10.66.67.2:80", "never shown"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status missing %q:\n%s", want, out)
		}
	}
	run(0, "endpoint", "rm", "-name", "lw-test", "wolf.example:51888")
	run(0, "forward", "rm", "-name", "lw-test", "17861")
	run(2, "forward", "frobnicate", "-name", "lw-test")
	run(2, "status", "-name", "lw-test", "extra")
	out = run(0, "remove", "-name", "lw-test")
	if !strings.Contains(out, "revoke") {
		t.Fatalf("remove output:\n%s", out)
	}
	if _, err := os.Stat(client.Root(data)); !os.IsNotExist(err) {
		t.Fatalf("client data left behind: %v", err)
	}
	for _, k := range []string{privB64, pskB64, srv.String()} {
		if strings.Contains(all.String(), k) {
			t.Fatal("a key reached the command output")
		}
	}
}

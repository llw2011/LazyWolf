package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/store"
)

func TestDoctorLoginProtect(t *testing.T) {
	vip := netip.MustParseAddr("10.66.67.2")
	svcs := []store.Service{
		{Name: "rdp", VirtualIP: vip, Port: 13389, TargetHost: "127.0.0.1", TargetPort: 3389},
		{Name: "webui", VirtualIP: vip, Port: 3389, TargetHost: "127.0.0.1", TargetPort: 7862},
		{Name: "nas", VirtualIP: vip, Port: 22, TargetHost: "192.168.210.5", TargetPort: 22},
		{Name: "app", VirtualIP: vip, Port: 8080, TargetHost: "127.0.0.1", TargetPort: 8080, LoginProtect: store.Bool(true)},
		{Name: "ssh", VirtualIP: vip, Port: 22, TargetHost: "127.0.0.1", TargetPort: 22, LoginProtect: store.Bool(false)},
	}
	var b strings.Builder
	doctorLoginProtect(&b, svcs, func(h string) bool { return h == "127.0.0.1" })
	out := b.String()
	for _, want := range []string{
		"rdp 10.66.67.2:13389 -> 127.0.0.1:3389: login-protected (auto: local target port 3389)",
		"webui 10.66.67.2:3389 -> 127.0.0.1:7862: not protected (auto: target port is not a login port)",
		"nas 10.66.67.2:22 -> 192.168.210.5:22: not protected (auto: target is another host)",
		"app 10.66.67.2:8080 -> 127.0.0.1:8080: login-protected (login_protect=true)",
		"ssh 10.66.67.2:22 -> 127.0.0.1:22: not protected (login_protect=false)",
		"[22 3389 5900 5985 5986]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output lacks %q:\n%s", want, out)
		}
	}
}

func TestCheckConsoleAddr(t *testing.T) {
	cases := []struct {
		addr               string
		allowLAN, insecure bool
		ok                 bool
	}{
		{"127.0.0.1:7660", false, false, true},
		{"[::1]:7660", false, false, true},
		{"localhost:7660", false, false, true},
		{"127.0.0.1:7660", true, false, true}, // loopback with -allow-lan: HTTPS
		{"127.0.0.1:7660", false, true, true}, // -insecure-http alone: no effect
		{"0.0.0.0:7660", false, false, false},
		{"0.0.0.0:7660", false, true, false}, // -insecure-http does not imply -allow-lan
		{":7660", false, false, false},
		{"192.168.210.248:7660", false, false, false},
		{"0.0.0.0:7660", true, false, true}, // HTTPS on the LAN
		{"192.168.210.248:7660", true, false, true},
		{":7660", true, false, true},
		{"0.0.0.0:7660", true, true, true}, // explicit dev opt-in: plain HTTP
		{"192.168.210.248:7660", true, true, true},
		{"bad", true, true, false},
	}
	for _, c := range cases {
		err := checkConsoleAddr(c.addr, c.allowLAN)
		if (err == nil) != c.ok {
			t.Errorf("checkConsoleAddr(%q, lan=%v) err=%v, want ok=%v", c.addr, c.allowLAN, err, c.ok)
		}
		if err != nil && !c.allowLAN && !strings.Contains(err.Error(), "-allow-lan") {
			t.Errorf("checkConsoleAddr(%q): error does not name -allow-lan: %v", c.addr, err)
		}
	}
}

// TestRunRefusesLANWithoutOptIn: run exits with 2 before opening any
// socket or touching the data dir when a LAN console lacks -allow-lan.
// (-allow-lan itself is not run here: no non-loopback listener in tests.)
func TestRunRefusesLANWithoutOptIn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "never-created")
	for _, args := range [][]string{
		{"-console", "0.0.0.0:7660", "-insecure-http", "-data", dir},
		{"-console", "192.168.210.248:7660", "-data", dir},
	} {
		if code := cmdRun(args); code != 2 {
			t.Errorf("run %v = %d, want 2", args, code)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("data dir touched: %v", err)
	}
}

func TestParseWGListen(t *testing.T) {
	for in, ok := range map[string]bool{"0.0.0.0": true, "127.0.0.1": true, "::ffff:192.168.1.5": true, "::": false, "x": false, "": false} {
		if _, err := parseWGListen(in); (err == nil) != ok {
			t.Errorf("parseWGListen(%q) err=%v, want ok=%v", in, err, ok)
		}
	}
}

func TestParseDNS(t *testing.T) {
	cases := map[string]string{"": "invalid AddrPort", "1.1.1.1": "1.1.1.1:53", "127.0.0.1:5353": "127.0.0.1:5353", "[::1]:53": "[::1]:53"}
	for in, want := range cases {
		got, err := parseDNS(in)
		if err != nil || got.String() != want {
			t.Errorf("parseDNS(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"x", "1.1.1.1:0", "1.1.1.1:x"} {
		if _, err := parseDNS(bad); err == nil {
			t.Errorf("parseDNS(%q) accepted", bad)
		}
	}
}

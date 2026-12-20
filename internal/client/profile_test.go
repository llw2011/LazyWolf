package client

import (
	"errors"
	"strings"
	"testing"
)

func testProfile(t *testing.T) (*Profile, testKeys) {
	t.Helper()
	k := newTestKeys(t)
	c, err := ParseConf([]byte(k.confText("", "")))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Zero()
	p, err := NewProfile("home", &c)
	if err != nil {
		t.Fatal(err)
	}
	return p, k
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"home", "a", "lw-smoke_1", strings.Repeat("x", 32)} {
		if err := ValidName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Home", "-x", "_x", "a b", "a/b", `a\b`, "..", "a.b", "con", "nul", "com1", "lpt9", strings.Repeat("x", 33)} {
		if ValidName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNewProfileDefaults(t *testing.T) {
	k := newTestKeys(t)
	text := strings.Replace(strings.Replace(k.confText("", ""), "MTU = 1412\n", "", 1), "Endpoint = 192.168.210.188:51888\n", "", 1)
	c, err := ParseConf([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProfile("home", &c)
	if err != nil {
		t.Fatal(err)
	}
	if p.MTU != DefaultMTU || len(p.Endpoints) != 0 || p.Forwards == nil || !p.PresharedKey {
		t.Fatalf("%+v", p)
	}
}

func TestForwardValidation(t *testing.T) {
	p, _ := testProfile(t)
	f, err := ParseForward("17861=10.66.67.2:80")
	if err != nil || f.Listen.String() != "127.0.0.1:17861" || f.Target.String() != "10.66.67.2:80" || f.Proto != "tcp" {
		t.Fatalf("%v %v", f, err)
	}
	if err := p.AddForward(f); err != nil {
		t.Fatal(err)
	}
	g, _ := ParseForward("127.0.0.2:13389=10.66.67.2:3389")
	if err := p.AddForward(g); err != nil {
		t.Fatal(err)
	}
	for spec, want := range map[string]string{
		"127.0.0.1:17861=10.66.67.3:80":    "already forwarded",
		"192.168.210.5:8080=10.66.67.2:80": "loopback",
		"0.0.0.0:8080=10.66.67.2:80":       "loopback",
		"8080=10.66.68.2:80":               "outside the profile's AllowedIPs",
		"8080=192.168.210.1:80":            "outside the profile's AllowedIPs",
		"8080=10.66.66.3:80":               "own tunnel address",
		"8080=10.66.67.2:0":                "port 1-65535",
		"0=10.66.67.2:80":                  "port 1-65535",
		"[::1]:8080=10.66.67.2:80":         "IPv4",
		"8080=[fd00::2]:80":                "IPv4",
	} {
		fw, err := ParseForward(spec)
		if err == nil {
			err = p.AddForward(fw)
		}
		if err == nil || !errors.Is(err, ErrProfile) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", spec, err, want)
		}
	}
	for _, spec := range []string{"8080", "8080=", "=10.66.67.2:80", "x=10.66.67.2:80", "8080=10.66.67.2", "70000=10.66.67.2:80"} {
		if _, err := ParseForward(spec); err == nil {
			t.Errorf("%q parsed", spec)
		}
	}
	// allowLAN (run -L) admits a specific LAN listener, never 0.0.0.0;
	// never the default.
	lan, _ := ParseForward("192.168.1.5:8080=10.66.67.2:80")
	if err := p.CheckForward(lan, true); err != nil {
		t.Errorf("allowLAN: %v", err)
	}
	if err := p.CheckForward(lan, false); err == nil {
		t.Error("LAN listener accepted without allowLAN")
	}
	any4, _ := ParseForward("0.0.0.0:8080=10.66.67.2:80")
	if err := p.CheckForward(any4, true); err == nil {
		t.Error("allowLAN accepted 0.0.0.0")
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.RemoveForward("17861=10.66.67.3:80"); err == nil {
		t.Error("rm with a different target succeeded")
	}
	if got, err := p.RemoveForward("17861"); err != nil || got != f {
		t.Fatalf("rm: %v %v", got, err)
	}
	if got, err := p.RemoveForward("127.0.0.2:13389=10.66.67.2:3389"); err != nil || got != g {
		t.Fatalf("rm spec: %v %v", got, err)
	}
	if _, err := p.RemoveForward("17861"); err == nil || len(p.Forwards) != 0 {
		t.Fatal("rm of a missing forward succeeded")
	}
}

func TestEndpoints(t *testing.T) {
	p, _ := testProfile(t)
	if err := p.AddEndpoint("wolf.example.com:51888", false); err != nil {
		t.Fatal(err)
	}
	if err := p.AddEndpoint("203.0.113.7:51888", true); err != nil {
		t.Fatal(err)
	}
	want := []string{"203.0.113.7:51888", "192.168.210.188:51888", "wolf.example.com:51888"}
	if strings.Join(p.Endpoints, " ") != strings.Join(want, " ") {
		t.Fatalf("order %v", p.Endpoints)
	}
	for ep, want := range map[string]string{
		"WOLF.example.com:51888": "already in the list",
		"wolf.example.com":       "endpoint",
		"0.0.0.0:51888":          "endpoint",
		"224.0.0.1:51888":        "endpoint",
		"host:0":                 "endpoint",
	} {
		if err := p.AddEndpoint(ep, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", ep, err)
		}
	}
	if err := p.RemoveEndpoint("Wolf.Example.com:51888"); err != nil {
		t.Fatal(err)
	}
	if err := p.RemoveEndpoint("wolf.example.com:51888"); err == nil {
		t.Fatal("removed twice")
	}
	for i := len(p.Endpoints); i < MaxEndpoints; i++ {
		if err := p.AddEndpoint("e"+string(rune('a'+i))+".example:1", false); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.AddEndpoint("full.example:1", false); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("err = %v", err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestUDPForwardValidation(t *testing.T) {
	p, _ := testProfile(t)
	u, err := ParseForward("udp:15353=10.66.67.2:53")
	if err != nil || u.Proto != "udp" || u.Listen.String() != "127.0.0.1:15353" || u.Target.String() != "10.66.67.2:53" {
		t.Fatalf("%v %v", u, err)
	}
	if f, err := ParseForward(" tcp:127.0.0.2:15353=10.66.67.2:53"); err != nil || f.Proto != "tcp" || f.Listen.String() != "127.0.0.2:15353" {
		t.Fatalf("tcp: prefix: %v %v", f, err)
	}
	for _, spec := range []string{"sctp:15353=10.66.67.2:53", "udp:=10.66.67.2:53", "udp:15353", "UDP:15353=10.66.67.2:53"} {
		if _, err := ParseForward(spec); err == nil {
			t.Errorf("%q parsed", spec)
		}
	}
	if err := p.CheckForward(Forward{Proto: "sctp", Listen: u.Listen, Target: u.Target}, false); err == nil || !strings.Contains(err.Error(), "tcp or udp") {
		t.Errorf("sctp: %v", err)
	}
	// TCP and UDP may share a listen address; the same proto may not.
	tcp := u
	tcp.Proto = "tcp"
	if err := p.AddForward(u); err != nil {
		t.Fatal(err)
	}
	if err := p.AddForward(tcp); err != nil {
		t.Fatalf("tcp on the udp listen address: %v", err)
	}
	if err := p.AddForward(u); err == nil || !strings.Contains(err.Error(), "already forwarded") {
		t.Fatalf("duplicate udp: %v", err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.RunForwards([]Forward{u}, false); err == nil || !strings.Contains(err.Error(), "used twice") {
		t.Fatalf("-L duplicate udp: %v", err)
	}
	dup := *p
	dup.Forwards = []Forward{u, u}
	if err := dup.Validate(); err == nil {
		t.Fatal("profile with two identical udp forwards validated")
	}
	// Listen rules are the TCP ones: loopback by default; with allowLAN a
	// specific unicast address, never 0.0.0.0, broadcast or multicast.
	for spec, allowLAN := range map[string]bool{
		"udp:192.168.1.5:5353=10.66.67.2:53":     false,
		"udp:0.0.0.0:5353=10.66.67.2:53":         true,
		"udp:255.255.255.255:5353=10.66.67.2:53": true,
		"udp:224.0.0.251:5353=10.66.67.2:53":     true,
		"udp:5353=10.66.68.2:53":                 false,
		"udp:5353=10.66.66.3:53":                 false,
	} {
		f, err := ParseForward(spec)
		if err == nil {
			err = p.CheckForward(f, allowLAN)
		}
		if err == nil || !errors.Is(err, ErrProfile) {
			t.Errorf("%s (allowLAN %v): err = %v", spec, allowLAN, err)
		}
	}
	lan, _ := ParseForward("udp:192.168.1.5:5353=10.66.67.2:53")
	if err := p.CheckForward(lan, true); err != nil {
		t.Errorf("allowLAN udp: %v", err)
	}
	// rm picks the protocol from the prefix (none = tcp).
	if f, err := p.RemoveForward("udp:15353"); err != nil || f.Proto != "udp" {
		t.Fatalf("rm udp: %v %v", f, err)
	}
	if len(p.Forwards) != 1 || p.Forwards[0].Proto != "tcp" {
		t.Fatalf("after rm udp: %v", p.Forwards)
	}
	if _, err := p.RemoveForward("udp:15353"); err == nil {
		t.Fatal("rm udp twice")
	}
	if _, err := p.RemoveForward("15353"); err != nil {
		t.Fatalf("rm tcp: %v", err)
	}
}

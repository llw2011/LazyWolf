package profilecheck

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"lazywolf/internal/keys"
)

func validFields() Fields {
	return Fields{
		Address: netip.MustParsePrefix("10.66.66.2/32"),
		DNS:     []netip.Addr{netip.MustParseAddr("10.66.66.1")}, MTU: 1412,
		ServerPublicKey:     keys.PublicKey{1},
		AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("10.66.67.0/24")},
		PersistentKeepalive: 25, Endpoints: []string{"server.example:51888"},
		ConsoleSPKISHA256: strings.Repeat("ab", 32),
	}
}

func TestCommonBoundaries(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Fields)
		want string
	}{
		{"missing address", func(p *Fields) { p.Address = netip.Prefix{} }, "address"},
		{"IPv6 address", func(p *Fields) { p.Address = netip.MustParsePrefix("fd00::2/128") }, "address"},
		{"mapped address", func(p *Fields) { p.Address = netip.MustParsePrefix("::ffff:10.66.66.2/128") }, "address"},
		{"non-host address", func(p *Fields) { p.Address = netip.MustParsePrefix("10.66.66.2/24") }, "address"},
		{"invalid DNS", func(p *Fields) { p.DNS = []netip.Addr{{}} }, "dns"},
		{"IPv6 DNS", func(p *Fields) { p.DNS = []netip.Addr{netip.MustParseAddr("::1")} }, "dns"},
		{"low MTU", func(p *Fields) { p.MTU = 1279 }, "mtu"},
		{"high MTU", func(p *Fields) { p.MTU = 1501 }, "mtu"},
		{"missing public key", func(p *Fields) { p.ServerPublicKey = keys.PublicKey{} }, "server public key"},
		{"no routes", func(p *Fields) { p.AllowedIPs = nil }, "allowed_ips empty"},
		{"invalid route", func(p *Fields) { p.AllowedIPs = []netip.Prefix{{}} }, "allowed_ips"},
		{"IPv6 route", func(p *Fields) { p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("fd00::/64")} }, "allowed_ips"},
		{"route host bits", func(p *Fields) { p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.66.67.1/24")} }, "allowed_ips"},
		{"negative keepalive", func(p *Fields) { p.PersistentKeepalive = -1 }, "persistent_keepalive"},
		{"keepalive overflow", func(p *Fields) { p.PersistentKeepalive = 65536 }, "persistent_keepalive"},
		{"bad endpoint", func(p *Fields) { p.Endpoints = []string{"server.example"} }, "endpoint 1 invalid"},
		{"IPv6 endpoint", func(p *Fields) { p.Endpoints = []string{"[::1]:51888"} }, "endpoint 1 invalid"},
		{"zero endpoint port", func(p *Fields) { p.Endpoints = []string{"server.example:0"} }, "endpoint 1 invalid"},
		{"unreachable endpoint", func(p *Fields) { p.Endpoints = []string{"0.0.0.0:51888"} }, "endpoint 1 invalid"},
		{"case duplicate endpoint", func(p *Fields) { p.Endpoints = []string{"Server.Example:51888", "server.example:51888"} }, "duplicate endpoint"},
		{"too many endpoints", func(p *Fields) { p.Endpoints = make([]string, 9) }, "more than 8 endpoints"},
		{"resolver name", func(p *Fields) { p.Resolver = "dns.example:53" }, "resolver"},
		{"resolver IPv6", func(p *Fields) { p.Resolver = "[::1]:53" }, "resolver"},
		{"resolver zero port", func(p *Fields) { p.Resolver = "192.0.2.1:0" }, "resolver"},
		{"resolver no port", func(p *Fields) { p.Resolver = "192.0.2.1" }, "resolver"},
		{"pin length", func(p *Fields) { p.ConsoleSPKISHA256 = "ab" }, "console_spki_sha256"},
		{"pin uppercase", func(p *Fields) { p.ConsoleSPKISHA256 = strings.Repeat("AB", 32) }, "console_spki_sha256"},
		{"pin nonhex", func(p *Fields) { p.ConsoleSPKISHA256 = strings.Repeat("zz", 32) }, "console_spki_sha256"},
		{"pin zero", func(p *Fields) { p.ConsoleSPKISHA256 = strings.Repeat("00", 32) }, "console_spki_sha256"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, required := range []bool{false, true} {
				p := validFields()
				test.edit(&p)
				if err := Validate(p, required); err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("requireEndpoint=%v: got %v, want %s", required, err, test.want)
				}
			}
		})
	}
}

func TestPlatformCompatibilityAndNoMutation(t *testing.T) {
	p := validFields()
	for _, mtu := range []int{1280, 1500} {
		for _, keepalive := range []int{0, 65535} {
			p.MTU, p.PersistentKeepalive = mtu, keepalive
			if err := Validate(p, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	p.Endpoints = nil
	if err := Validate(p, false); err != nil {
		t.Fatalf("Windows imported profile can lack endpoints: %v", err)
	}
	if err := Validate(p, true); err == nil || err.Error() != "no endpoint" {
		t.Fatalf("Android must have an endpoint: %v", err)
	}
	p = validFields()
	p.Endpoints = []string{"Server.Example:51888", "192.0.2.10:51888"}
	p.Resolver = "192.0.2.53:53"
	before := validFields()
	before.Endpoints = append([]string(nil), p.Endpoints...)
	before.Resolver = p.Resolver
	if err := Validate(p, true); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, before) {
		t.Fatal("validation changed public metadata or endpoint priority")
	}
	// Empty DNS/pin and an IPv4 default route retain the pre-extraction
	// acceptance rules. Android's later route clamp is a separate boundary.
	p.DNS, p.ConsoleSPKISHA256 = nil, ""
	p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if err := Validate(p, true); err != nil {
		t.Fatal(err)
	}
}

func TestSchemaAndNamePolicies(t *testing.T) {
	if err := Schema(1); err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{-1, 0, 2} {
		if Schema(version) == nil {
			t.Errorf("accepted schema %d", version)
		}
	}
	for _, name := range []string{"home", "1", "home_2", "home-2", strings.Repeat("a", 32)} {
		for _, windows := range []bool{false, true} {
			if err := Name(name, windows); err != nil {
				t.Errorf("valid %q (windows=%v): %v", name, windows, err)
			}
		}
	}
	for _, name := range []string{"", "_home", "-home", "HOME", "a.b", "a/b", `a\b`, "设备", strings.Repeat("a", 33)} {
		for _, windows := range []bool{false, true} {
			if Name(name, windows) == nil {
				t.Errorf("accepted %q (windows=%v)", name, windows)
			}
		}
	}
	for _, name := range []string{"con", "prn", "aux", "nul", "com0", "com9", "lpt0", "lpt9"} {
		if Name(name, true) == nil || Name(name, false) != nil {
			t.Errorf("reserved filename policy changed for %q", name)
		}
	}
}

func TestClaimCapabilitiesNotEchoed(t *testing.T) {
	for _, value := range []string{"lazywolf://claim?u=TOKEN-NOT-TO-ECHO", "https://host/claim/TOKEN-NOT-TO-ECHO"} {
		p := validFields()
		p.Endpoints = []string{value}
		for _, err := range []error{Name(value, true), Name(value, false), Validate(p, true)} {
			if err == nil || strings.Contains(err.Error(), "TOKEN-NOT-TO-ECHO") {
				t.Fatalf("claim capability accepted or echoed: %v", err)
			}
		}
	}
}

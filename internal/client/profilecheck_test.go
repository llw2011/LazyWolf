package client

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"lazywolf/internal/keys"
)

// Exercise the public wrapper as well as the shared package: omitting a field
// from its validation view must not silently make a saved profile acceptable.
func TestProfileSharedValidationWiring(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Profile)
	}{
		{"schema", func(p *Profile) { p.Schema++ }},
		{"name", func(p *Profile) { p.Name = "con" }},
		{"address", func(p *Profile) { p.Address = netip.MustParsePrefix("10.66.66.2/24") }},
		{"dns", func(p *Profile) { p.DNS = []netip.Addr{netip.MustParseAddr("::1")} }},
		{"mtu", func(p *Profile) { p.MTU = 1501 }},
		{"server key", func(p *Profile) { p.ServerPublicKey = keys.PublicKey{} }},
		{"routes", func(p *Profile) { p.AllowedIPs = nil }},
		{"keepalive", func(p *Profile) { p.PersistentKeepalive = -1 }},
		{"endpoint", func(p *Profile) { p.Endpoints = []string{"bad"} }},
		{"pin", func(p *Profile) { p.ConsoleSPKISHA256 = strings.Repeat("AB", 32) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, _ := testProfile(t)
			test.edit(p)
			if err := p.Validate(); err == nil || !errors.Is(err, ErrProfile) {
				t.Fatalf("bad %s accepted or lost client error identity: %v", test.name, err)
			}
		})
	}
	p, _ := testProfile(t)
	p.Endpoints = nil
	if err := p.Validate(); err != nil {
		t.Fatalf("imported Windows profile without endpoints rejected: %v", err)
	}
	for _, name := range []string{"lazywolf://claim?u=TOKEN-NOT-TO-ECHO", "https://example/claim/TOKEN-NOT-TO-ECHO"} {
		if err := ValidName(name); !errors.Is(err, ErrProfile) || strings.Contains(err.Error(), "TOKEN-NOT-TO-ECHO") {
			t.Fatalf("name error identity or redaction changed: %v", err)
		}
	}
}

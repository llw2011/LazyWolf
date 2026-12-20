package client

import (
	"net/netip"
	"testing"
)

func TestInferServerTunnelIPOfficialAllowedIPs(t *testing.T) {
	// Official client AllowedIPs are the server tunnel /32 plus the
	// service CIDR only (see clientconf.FromDelivery). They do not
	// contain the device's own address.
	server := netip.MustParseAddr("10.66.66.1")
	allowed := []netip.Prefix{
		netip.MustParsePrefix("10.66.66.1/32"),
		netip.MustParsePrefix("10.66.67.0/24"),
	}
	self := netip.MustParseAddr("10.66.66.5")
	got := inferServerTunnelIP(self, allowed)
	if got != server {
		t.Fatalf("inferred %v, want %s", got, server)
	}
	if allowed[0].Contains(self) || allowed[1].Contains(self) {
		t.Fatal("test fixture no longer matches official AllowedIPs")
	}
}

func TestInferServerTunnelIPSkipsSelfAndNeedsSingle32(t *testing.T) {
	self := netip.MustParseAddr("10.66.66.5")
	if got := inferServerTunnelIP(self, nil); got.IsValid() {
		t.Fatalf("empty AllowedIPs: %v", got)
	}
	onlyService := []netip.Prefix{netip.MustParsePrefix("10.66.67.0/24")}
	if got := inferServerTunnelIP(self, onlyService); got.IsValid() {
		t.Fatalf("service CIDR only: %v", got)
	}
	withSelf := []netip.Prefix{
		netip.PrefixFrom(self, 32),
		netip.MustParsePrefix("10.66.66.1/32"),
	}
	if got := inferServerTunnelIP(self, withSelf); got.String() != "10.66.66.1" {
		t.Fatalf("should skip the device /32: %v", got)
	}
}

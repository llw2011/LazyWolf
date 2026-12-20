package devicecatalog

import (
	"net/netip"
	"slices"
	"testing"
)

func TestConfirmedCandidateIndex(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.10:4000")
	b := netip.MustParseAddrPort("192.0.2.10:4001")
	nat := netip.MustParseAddrPort("198.51.100.2:5000")
	for _, tc := range []struct {
		name string
		next []netip.AddrPort
		live netip.AddrPort
		want int
	}{
		{"translated source", []netip.AddrPort{b, a}, nat, 1},
		{"observed source published", []netip.AddrPort{nat, a}, nat, 0},
		{"new port only", []netip.AddrPort{b}, nat, -1},
		{"withdrawn", nil, nat, -1},
		{"former live candidate removed", []netip.AddrPort{a}, b, -1},
	} {
		if got := ConfirmedCandidateIndex(tc.next, []netip.AddrPort{a, b}, 0, tc.live); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestOrderPunchEndpointsPrefersLAN(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("192.168.50.8")}
	cands := []string{"203.0.113.8:54143", "192.168.50.24:54143", "10.0.0.5:9"}
	got := OrderPunchEndpoints(local, cands)
	want := netip.MustParseAddrPort("192.168.50.24:54143")
	if len(got) == 0 || got[0] != want {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestOrderPunchEndpointsPublicBeforeForeignPrivate(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("192.168.52.8")}
	cands := []string{"192.168.50.8:53482", "198.51.100.47:53482"}
	got := OrderPunchEndpoints(local, cands)
	if len(got) != 1 {
		t.Fatalf("len %d want 1 (foreign private omitted): %v", len(got), got)
	}
	want0 := netip.MustParseAddrPort("198.51.100.47:53482")
	if got[0] != want0 {
		t.Fatalf("got %v want %v", got[0], want0)
	}
}

func TestOrderPunchEndpointsDropsForeignPrivateOnly(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("192.168.50.8")}
	cands := []string{"192.168.52.8:51121", "192.168.52.1:51121"}
	got := OrderPunchEndpoints(local, cands)
	if len(got) != 0 {
		t.Fatalf("want no candidates for foreign-only private, got %v", got)
	}
}

func TestHairpinPublicCandidate(t *testing.T) {
	pub := netip.MustParseAddr("203.0.113.55")
	got := HairpinPublicCandidate("192.168.52.1:56106", pub)
	if got != "203.0.113.55:56106" {
		t.Fatalf("got %q", got)
	}
	if HairpinPublicCandidate("198.51.100.47:64921", pub) != "" {
		t.Fatal("public observed must not synthesize another mapping")
	}
	if HairpinPublicCandidate("192.168.52.1:56106", netip.MustParseAddr("192.168.1.1")) != "" {
		t.Fatal("private publicIP refused")
	}
}

func TestMergePunchCandidates(t *testing.T) {
	got := MergePunchCandidates([]string{"192.168.50.24:1", "127.0.0.1:9", "192.168.50.24:1"}, "198.51.100.1:2")
	if len(got) != 2 || got[0] != "192.168.50.24:1" || got[1] != "198.51.100.1:2" {
		t.Fatalf("%v", got)
	}
}

func TestOrderCatalogPunchEndpointsKeepsEligibleMappingsAtCapacity(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("10.2.1.1")}
	reported := []string{
		"10.2.1.11:4000", "10.2.1.12:4000", "10.2.1.13:4000", "10.2.1.14:4000",
		"10.2.1.15:4000", "10.2.1.16:4000", "10.2.1.17:4000", "10.2.1.18:4000",
	}
	observed := netip.MustParseAddrPort("10.2.1.99:5000")
	mapped := netip.MustParseAddrPort("203.0.113.10:5000")
	got := OrderCatalogPunchEndpoints(local, reported, netip.Addr{}, observed.String(), mapped.String())
	if len(got) != MaxPunchEndpoints || got[0].String() != reported[0] ||
		!slices.Contains(got, observed) || got[len(got)-1] != mapped {
		t.Fatalf("lost LAN priority or an eligible mapping: %v", got)
	}
	offLAN := netip.MustParseAddrPort("192.168.44.8:5000")
	got = OrderObservedPunchEndpoints(local, reported, "10.2.1.1:4200", offLAN.String(), mapped.String(), true)
	if len(got) != MaxPunchEndpoints || got[0].String() != reported[0] ||
		got[len(got)-2] != offLAN || got[len(got)-1] != mapped {
		t.Fatalf("lost LAN priority or a verified private mapping: %v", got)
	}
	// The ordinary candidate list never trusts ports on the shared WAN.
	got = OrderCatalogPunchEndpoints(local, reported, mapped.Addr(), mapped.String(), "")
	if len(got) != MaxPunchEndpoints || slices.Contains(got, mapped) {
		t.Fatalf("same-site hairpin was retained: %v", got)
	}
	before := slices.Clone(got)
	got = AppendObservedHairpin(got, "203.0.113.10:4200", mapped.String())
	if len(got) != MaxPunchEndpoints || !slices.Equal(got[:MaxPunchEndpoints-1], before[:MaxPunchEndpoints-1]) || got[MaxPunchEndpoints-1] != mapped {
		t.Fatalf("did not reserve just the last slot for the observed mapping: %v", got)
	}
}

func TestOrderObservedPunchEndpointsPrivatePort(t *testing.T) {
	const self, peer, otherPort = "10.2.1.1:4200", "192.168.44.8:59001", "192.168.44.8:4000"
	local := []netip.Addr{netip.MustParseAddr("10.2.1.1")}
	reported := []string{otherPort, "192.168.44.7:4000", "10.7.7.1:5000", "10.2.1.9:4100"}
	got := OrderObservedPunchEndpoints(local, reported, self, peer, "203.0.113.10:59001", true)
	want := CatalogPunchEndpoints([]string{"10.2.1.9:4100", peer, "203.0.113.10:59001"})
	if !slices.Equal(got, want) {
		t.Fatalf("expected only the observed tuple across LANs: got %v want %v", got, want)
	}

	// Another interface already allows both ports. Reordering must not
	// withdraw the existing authenticated path or duplicate the new port.
	local = append(local, netip.MustParseAddr("192.168.44.50"))
	previous := CatalogPunchEndpoints([]string{otherPort})
	got = OrderObservedPunchEndpoints(local, []string{otherPort, peer}, self, peer, "", true)
	if !slices.Equal(got, CatalogPunchEndpoints([]string{peer, otherPort})) ||
		ConfirmedCandidateIndex(got, previous, 0, previous[0]) != 1 {
		t.Fatalf("observed port must lead and preserve the old path: %v", got)
	}
}

func TestOrderObservedPunchEndpointsRequiresPrivatePair(t *testing.T) {
	const peer = "192.168.44.8:59001"
	for _, viewer := range []string{
		"", "127.0.0.1:4500", "10.2.1.1:0", "100.64.0.1:4500", "203.0.113.10:4500",
		"192.168.44.8:4500", "[::ffff:192.168.44.8]:4500",
	} {
		if got := OrderObservedPunchEndpoints(nil, []string{peer}, viewer, peer, "", true); len(got) != 0 {
			t.Errorf("viewer %q should not gain an extra private candidate: %v", viewer, got)
		}
	}
}

func TestObservedHairpinOnlyMatchesDistinctPublicMappings(t *testing.T) {
	for _, pair := range [][2]string{
		{"203.0.113.10:4500", "203.0.113.10:4500"},
		{"203.0.113.10:4500", "[::ffff:203.0.113.10]:4500"},
		{"203.0.113.10:4500", "192.0.2.10:4501"},
		{"10.0.0.1:4500", "10.0.0.1:4501"},
		{"100.64.0.1:4500", "100.64.0.1:4501"},
		{"127.0.0.1:4500", "127.0.0.1:4501"},
		{"203.0.113.10:4500", "203.0.113.10:0"},
		{"", "203.0.113.10:4501"},
	} {
		if got := AppendObservedHairpin(nil, pair[0], pair[1]); len(got) != 0 {
			t.Errorf("unexpected mapping for %v: %v", pair, got)
		}
	}
	got := AppendObservedHairpin(nil, "203.0.113.10:4500", "203.0.113.10:4501")
	got = AppendObservedHairpin(got, "203.0.113.10:4500", "203.0.113.10:4501")
	if len(got) != 1 || got[0].String() != "203.0.113.10:4501" {
		t.Fatalf("expected one observed candidate without a LAN address: %v", got)
	}
}

func TestOrderPunchEndpointsSameSiteKeepsCrossLANPrivate(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("192.168.50.8")}
	cands := []string{"192.168.51.29:38216", "198.51.100.47:38216"}
	same := netip.MustParseAddr("198.51.100.47")
	got := OrderPunchEndpointsSameSite(local, cands, same)
	if len(got) != 1 || got[0].String() != "192.168.51.29:38216" {
		t.Fatalf("got %v want only same-site private", got)
	}
}

func TestSharedPublicObserved(t *testing.T) {
	got := SharedPublicObserved("198.51.100.47:1", "198.51.100.47:2")
	if got.String() != "198.51.100.47" {
		t.Fatalf("got %v", got)
	}
	if SharedPublicObserved("198.51.100.47:1", "203.0.113.4:2").IsValid() {
		t.Fatal("different publics")
	}
	if SharedPublicObserved("192.168.1.1:1", "192.168.1.1:2").IsValid() {
		t.Fatal("private shared refused")
	}
}

func TestCatalogPunchEndpointsPreservesCrossLAN(t *testing.T) {
	got := CatalogPunchEndpoints([]string{"192.168.51.29:9", "198.51.100.47:9", "127.0.0.1:9"})
	if len(got) != 2 || got[0].String() != "192.168.51.29:9" || got[1].String() != "198.51.100.47:9" {
		t.Fatalf("%v", got)
	}
}

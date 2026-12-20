package devicecatalog

import (
	"net/netip"
	"slices"
	"testing"
)

func TestPortHintPreservesOnlyConfirmedPortMapping(t *testing.T) {
	private := netip.MustParseAddrPort("10.1.2.3:41000")
	verified := netip.MustParseAddrPort("192.168.8.2:41000")
	update := []netip.AddrPort{netip.MustParseAddrPort("10.1.2.3:42000")}
	want := netip.MustParseAddrPort("192.168.8.2:42000")
	var hint PortHint
	hint.Learn(verified, []netip.AddrPort{verified, private})
	translated := hint.Candidates(update)
	if !slices.Equal(translated, []netip.AddrPort{want, update[0]}) {
		t.Fatalf("lost original or translated candidate: %v", translated)
	}
	hint.Learn(want, translated)
	if !slices.Equal(hint.Candidates(update), translated) || !slices.Equal(hint.Candidates(translated), translated) {
		t.Fatal("unchanged catalog disturbed a learned route")
	}
	for _, other := range []string{"10.1.2.4:42000", "10.1.2.3:80", "203.0.113.2:42000"} {
		next := []netip.AddrPort{netip.MustParseAddrPort(other)}
		if !slices.Equal(hint.Candidates(next), next) {
			t.Fatalf("hint escaped its scope: %s", other)
		}
	}
	if len(hint.Candidates(nil)) != 0 {
		t.Fatal("resurrected a withdrawn endpoint")
	}
	for _, previous := range [][]netip.AddrPort{
		{netip.MustParseAddrPort("10.1.2.3:41999")},
		{private, netip.MustParseAddrPort("10.1.2.4:41000")},
	} {
		var unknown PortHint
		unknown.Learn(verified, previous)
		if !slices.Equal(unknown.Candidates(update), update) {
			t.Fatal("guessed an ambiguous translation")
		}
	}
}

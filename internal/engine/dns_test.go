package engine

import (
	"net/netip"
	"testing"
)

func TestPickResolver(t *testing.T) {
	a := netip.MustParseAddr
	cases := []struct {
		in   []netip.Addr
		want string
	}{
		{nil, "invalid AddrPort"},
		{[]netip.Addr{a("fec0:0:0:ffff::1"), a("2001:db8::53"), a("192.168.1.1")}, "192.168.1.1:53"},
		{[]netip.Addr{a("fec0:0:0:ffff::1"), a("2001:db8::53")}, "[2001:db8::53]:53"},
		{[]netip.Addr{a("0.0.0.0"), a("::ffff:10.0.0.1")}, "10.0.0.1:53"},
	}
	for _, c := range cases {
		if got := pickResolver(c.in).String(); got != c.want {
			t.Errorf("pickResolver(%v) = %s, want %s", c.in, got, c.want)
		}
	}
}

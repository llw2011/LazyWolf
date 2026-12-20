package engine

import (
	"net/netip"
	"slices"
)

// In-tunnel DNS: clients use the server tunnel address
// (10.66.66.1) as resolver. TCP and UDP port 53 there are proxied like any
// other flow to one upstream resolver: the -dns flag if given, else the
// first system resolver found at start (IPv4 preferred). There is no
// cache, no rewriting and no local zone. Only active devices may use it.

// pickResolver chooses the upstream from candidate resolver addresses:
// first IPv4, else first usable IPv6; never an unspecified, multicast or
// deprecated site-local (fec0::/10) address.
func pickResolver(cands []netip.Addr) netip.AddrPort {
	siteLocal := netip.MustParsePrefix("fec0::/10")
	ok := func(a netip.Addr) bool {
		return a.IsValid() && !a.IsUnspecified() && !a.IsMulticast() && !siteLocal.Contains(a)
	}
	if i := slices.IndexFunc(cands, func(a netip.Addr) bool { return ok(a) && a.Unmap().Is4() }); i >= 0 {
		return netip.AddrPortFrom(cands[i].Unmap(), 53)
	}
	if i := slices.IndexFunc(cands, ok); i >= 0 {
		return netip.AddrPortFrom(cands[i], 53)
	}
	return netip.AddrPort{}
}

// systemResolver returns the host's resolver (invalid if none found).
func systemResolver() netip.AddrPort { return pickResolver(systemResolverAddrs()) }

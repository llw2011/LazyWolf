package devicecatalog

import (
	"net/netip"
	"slices"
	"sort"
)

const MaxPunchEndpoints = 8

// Punchable reports whether an observed UDP endpoint is usable as a
// device-to-device hole-punch target. Loopback, unspecified and multicast
// addresses are never published: a peer that only reaches the server
// through the self-built TLS relay appears as 127.0.0.1 on the hub leg,
// which cannot be a punch target. Private LAN addresses remain punchable.
func Punchable(ap netip.AddrPort) bool {
	if !ap.IsValid() {
		return false
	}
	a := ap.Addr().Unmap()
	if !a.Is4() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return false
	}
	return ap.Port() != 0
}

// PunchableEndpoint parses host:port and returns the canonical string when
// punchable, otherwise empty.
func PunchableEndpoint(ep string) string {
	ap, err := netip.ParseAddrPort(ep)
	if err != nil || !Punchable(ap) {
		return ""
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
}

// SameLAN24 reports whether a and b share an IPv4 /24 (common home LAN hint).
func SameLAN24(a, b netip.Addr) bool {
	a, b = a.Unmap(), b.Unmap()
	if !a.Is4() || !b.Is4() {
		return false
	}
	aa, bb := a.As4(), b.As4()
	return aa[0] == bb[0] && aa[1] == bb[1] && aa[2] == bb[2]
}

// MergePunchCandidates keeps reports before server observations. Do not cap
// this intermediate list: the viewer may have no route to any reported LAN.
func MergePunchCandidates(reported []string, observed ...string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(reported)+len(observed))
	add := func(raw string) {
		ep := PunchableEndpoint(raw)
		if ep == "" || seen[ep] {
			return
		}
		seen[ep] = true
		out = append(out, ep)
	}
	for _, r := range reported {
		add(r)
	}
	for _, r := range observed {
		add(r)
	}
	return out
}

// OrderCatalogPunchEndpoints applies the viewer's existing LAN and hairpin
// rules before enforcing the wire limit. Only retain an observed port or its
// public mapping if it survived those rules. Keep the order of all survivors.
func OrderCatalogPunchEndpoints(local []netip.Addr, reported []string, sameSite netip.Addr, observed, mapped string) []netip.AddrPort {
	all := MergePunchCandidates(reported, observed, mapped)
	ordered := OrderPunchEndpointsSameSite(local, all, sameSite)
	return limitPunchEndpoints(ordered, observed, mapped)
}

func limitPunchEndpoints(ordered []netip.AddrPort, observed, mapped string) []netip.AddrPort {
	for i := len(ordered) - 1; len(ordered) > MaxPunchEndpoints; i-- {
		ep := ordered[i].String()
		if ep != observed && ep != mapped {
			ordered = slices.Delete(ordered, i, i+1)
		}
	}
	return ordered
}

// OrderObservedPunchEndpoints receives the two WireGuard source addresses
// seen by the hub. Reports never establish that the devices share a site.
// An additional candidate is only a hint: direct routing still needs a new
// authenticated handshake with the peer.
func OrderObservedPunchEndpoints(local []netip.Addr, reported []string, viewer, peer, mapped string, bothRecent bool) []netip.AddrPort {
	sameSite := SharedPublicObserved(viewer, peer)
	ordered := OrderCatalogPunchEndpoints(local, reported, sameSite, peer, mapped)
	if !bothRecent {
		return ordered
	}
	if sameSite.IsValid() {
		return AppendObservedHairpin(ordered, viewer, peer)
	}
	self, err1 := netip.ParseAddrPort(viewer)
	remote, err2 := netip.ParseAddrPort(peer)
	if err1 != nil || err2 != nil || !Punchable(self) || !Punchable(remote) {
		return ordered
	}
	src, dst := self.Addr().Unmap(), remote.Addr().Unmap()
	if !src.IsPrivate() || !dst.IsPrivate() || src == dst || slices.Contains(local, dst) {
		return ordered
	}
	// A private hub may see a gateway on a different subnet. Admit only
	// that exact tuple, never the peer's other reports on that subnet.
	// Keep LAN choices, but prefer the observed port over a reported port
	// on the same IP or a speculative public mapping.
	candidate := netip.AddrPortFrom(dst, remote.Port())
	i := 0
	for i < len(ordered) && ordered[i].Addr().IsPrivate() && ordered[i].Addr() != dst {
		i++
	}
	if old := slices.Index(ordered, candidate); old >= 0 {
		if old == i {
			return ordered
		}
		ordered = slices.Delete(ordered, old, old+1)
	}
	return limitPunchEndpoints(slices.Insert(ordered, i, candidate), candidate.String(), mapped)
}

// OrderPunchEndpoints ranks hole-punch candidates for this device.
// Keep only addresses that can plausibly succeed for this viewer:
//   - private addresses that share a /24 with a local address (same LAN)
//   - public / server-observed reflexive mappings
//
// Foreign RFC1918 addresses are omitted. They cannot succeed across NAT,
// previously outranked or delayed public candidates, and left mesh stuck
// sending handshakes into an unreachable LAN after the public try failed.
func OrderPunchEndpoints(local []netip.Addr, candidates []string) []netip.AddrPort {
	return OrderPunchEndpointsSameSite(local, candidates, netip.Addr{})
}

// OrderPunchEndpointsSameSite is OrderPunchEndpoints with same-NAT awareness.
// When sameSitePublic is the public IPv4 shared by the viewer and peer
// observations, private candidates are kept even across different /24s
// (routed home LANs). Omit the shared public address here: self-reported
// ports on that address cannot be used as verified hairpin candidates.
func OrderPunchEndpointsSameSite(local []netip.Addr, candidates []string, sameSitePublic netip.Addr) []netip.AddrPort {
	sameSitePublic = sameSitePublic.Unmap()
	sameSite := sameSitePublic.IsValid() && sameSitePublic.Is4() && !sameSitePublic.IsPrivate()
	var aps []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	for _, c := range candidates {
		ep := PunchableEndpoint(c)
		if ep == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(ep)
		if err != nil || seen[ap] {
			continue
		}
		addr := ap.Addr().Unmap()
		if sameSite && addr == sameSitePublic {
			continue
		}
		if addr.IsPrivate() {
			onLAN := false
			for _, loc := range local {
				if SameLAN24(loc, addr) {
					onLAN = true
					break
				}
			}
			if !onLAN && !sameSite {
				continue
			}
		}
		seen[ap] = true
		aps = append(aps, ap)
	}
	if len(aps) == 0 {
		return nil
	}
	score := func(ap netip.AddrPort) int {
		addr := ap.Addr()
		for _, loc := range local {
			if SameLAN24(loc, addr) {
				return 0
			}
		}
		if addr.IsPrivate() {
			return 1 // same-site private across /24
		}
		return 2 // public / reflexive
	}
	sort.SliceStable(aps, func(i, j int) bool {
		si, sj := score(aps[i]), score(aps[j])
		if si != sj {
			return si < sj
		}
		return aps[i].String() < aps[j].String()
	})
	return aps
}

// HairpinPublicCandidate builds a public punch target when the server only
// observed a private (hairpin) source for a peer that shares the server's
// site. publicIP is the server's published client-facing address (the host
// of settings.endpoint, resolved). The peer's UDP port is taken from
// observed. Empty when observed is not a private punchable endpoint or
// publicIP is not a public IPv4 address.
func HairpinPublicCandidate(observed string, publicIP netip.Addr) string {
	ap, err := netip.ParseAddrPort(observed)
	if err != nil || !Punchable(ap) {
		return ""
	}
	priv := ap.Addr().Unmap()
	if !priv.IsPrivate() {
		return ""
	}
	pub := publicIP.Unmap()
	if !pub.IsValid() || !pub.Is4() || pub.IsPrivate() || pub.IsLoopback() || pub.IsUnspecified() || pub.IsMulticast() || pub.IsLinkLocalUnicast() {
		return ""
	}
	return netip.AddrPortFrom(pub, ap.Port()).String()
}

// SharedPublicObserved returns the public IPv4 shared by two observed
// endpoints when both are punchable and use the same non-private address.
// Callers use this to treat the viewer and peer as co-located behind one WAN.
func SharedPublicObserved(a, b string) netip.Addr {
	first, _ := sharedPublicEndpoints(a, b)
	return first.Addr()
}

func sharedPublicEndpoints(a, b string) (netip.AddrPort, netip.AddrPort) {
	ap, err1 := netip.ParseAddrPort(a)
	bp, err2 := netip.ParseAddrPort(b)
	if err1 != nil || err2 != nil || !Punchable(ap) || !Punchable(bp) {
		return netip.AddrPort{}, netip.AddrPort{}
	}
	aa, bb := ap.Addr().Unmap(), bp.Addr().Unmap()
	if !aa.Is4() || aa != bb || aa.IsPrivate() {
		return netip.AddrPort{}, netip.AddrPort{}
	}
	return netip.AddrPortFrom(aa, ap.Port()), netip.AddrPortFrom(bb, bp.Port())
}

var carrierNATSpace = netip.MustParsePrefix("100.64.0.0/10")

// AppendObservedHairpin is only for recent hub observations, never device
// reports. A NAT may translate the source port and still support hairpinning.
// Only the exact observed port is worth trying after the LAN candidates.
func AppendObservedHairpin(ordered []netip.AddrPort, viewer, peer string) []netip.AddrPort {
	self, candidate := sharedPublicEndpoints(viewer, peer)
	if self == candidate || !candidate.Addr().IsGlobalUnicast() ||
		carrierNATSpace.Contains(candidate.Addr()) || slices.Contains(ordered, candidate) {
		return ordered
	}
	return append(ordered[:min(len(ordered), MaxPunchEndpoints-1)], candidate)
}

// CatalogPunchEndpoints parses catalog-provided endpoints for a mesh client.
// Order is preserved. The console already filtered candidates for this viewer
// (including same-site private addresses across different /24s), so this must
// not re-apply SameLAN24 omission.
func CatalogPunchEndpoints(candidates []string) []netip.AddrPort {
	var aps []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	for _, c := range candidates {
		ep := PunchableEndpoint(c)
		if ep == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(ep)
		if err != nil || seen[ap] {
			continue
		}
		seen[ap] = true
		aps = append(aps, ap)
	}
	return aps
}

// ConfirmedCandidateIndex maps an authenticated path to a new catalog. A
// NAT can translate both the address and port, so the live WireGuard endpoint
// may never have appeared in the catalog. In that case retain the path only
// while its original advertised candidate is still present.
func ConfirmedCandidateIndex(next, previous []netip.AddrPort, index int, live netip.AddrPort) int {
	if i := slices.Index(next, live); i >= 0 {
		return i
	}
	if index < 0 || index >= len(previous) || slices.Contains(previous, live) {
		return -1
	}
	return slices.Index(next, previous[index])
}

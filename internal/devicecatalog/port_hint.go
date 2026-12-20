package devicecatalog

import (
	"net/netip"
	"slices"
)

// PortHint is scoped to one verified peer and one tunnel. If a site gateway
// preserved the peer's UDP port, try that same gateway with a new advertised
// port before falling back to the ordinary catalog. A hint is never authority
// to install a route or change a firewall.
type PortHint struct {
	inside  netip.Addr
	outside netip.AddrPort
}

func (h *PortHint) Learn(live netip.AddrPort, advertised []netip.AddrPort) {
	if !Punchable(live) || !live.Addr().IsPrivate() {
		return
	}
	var inside netip.Addr
	for _, ep := range advertised {
		if !ep.Addr().IsPrivate() || ep.Port() != live.Port() || ep == live {
			continue
		}
		// There is no safe association if the peer has multiple private
		// interfaces on that port.
		if inside.IsValid() && inside != ep.Addr() {
			return
		}
		inside = ep.Addr()
	}
	if inside.IsValid() {
		h.inside, h.outside = inside, live
	}
}

func (h PortHint) Candidates(advertised []netip.AddrPort) []netip.AddrPort {
	if !h.inside.IsValid() {
		return advertised
	}
	for _, ep := range advertised {
		if ep.Addr() != h.inside || ep.Port() < 1024 {
			continue
		}
		hint := netip.AddrPortFrom(h.outside.Addr(), ep.Port())
		if slices.Contains(advertised, hint) {
			return advertised
		}
		return append([]netip.AddrPort{hint}, advertised...)
	}
	return advertised
}

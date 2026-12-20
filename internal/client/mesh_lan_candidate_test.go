package client

import (
	"net/netip"
	"testing"
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestNextSameLANCandidatePrefersOtherLANAddress(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("192.168.210.188")}
	old := localAddrs
	localAddrs = func() ([]netip.Addr, error) { return local, nil }
	defer func() { localAddrs = old }()
	cands := []netip.AddrPort{ap("192.168.210.248:59306"), ap("192.168.210.249:59306"), ap("203.0.113.9:59306")}
	if got := nextSameLANCandidate(cands, 0, local); got != 1 {
		t.Fatalf("next after silent .248 = %d, want 1 (.249)", got)
	}
	if got := nextSameLANCandidate(cands, 1, local); got != -1 {
		t.Fatalf("next after .249 = %d, want -1", got)
	}
	st := &meshPeerState{candidates: cands}
	if g := meshCandidateGrace(st); g != meshLANCandidateGrace {
		t.Fatalf("grace on .248 with .249 available = %v, want %v", g, meshLANCandidateGrace)
	}
	st.candIdx = 1
	if g := meshCandidateGrace(st); g != meshPromoteGrace {
		t.Fatalf("grace on last LAN candidate = %v, want %v", g, meshPromoteGrace)
	}
	st.candIdx = 0
	st.direct = true
	if g := meshCandidateGrace(st); g != meshPromoteGrace {
		t.Fatalf("grace while direct = %v, want %v", g, meshPromoteGrace)
	}
	st = &meshPeerState{candidates: []netip.AddrPort{ap("10.23.4.5:43000"), ap("203.0.113.9:53405")}}
	if meshCandidateGrace(st) != meshLANCandidateGrace {
		t.Fatal("off-subnet LAN guess stalled hub-observed mapping")
	}
	st.candIdx = 1
	if meshCandidateGrace(st) != meshPromoteGrace {
		t.Fatal("public endpoint lost its full handshake window")
	}
}

func TestAdoptLiveEndpointFollowsPeerSource(t *testing.T) {
	st := &meshPeerState{
		candidates: []netip.AddrPort{ap("192.168.210.248:59306"), ap("192.168.210.249:59306")},
		endpoint:   ap("192.168.210.248:59306"),
	}
	adoptLiveEndpointLocked(st, ap("192.168.210.249:59306"))
	if st.endpoint != ap("192.168.210.249:59306") || st.candIdx != 1 {
		t.Fatalf("endpoint %s idx %d, want .249 idx 1", st.endpoint, st.candIdx)
	}
	adoptLiveEndpointLocked(st, netip.AddrPort{})
	if st.endpoint != ap("192.168.210.249:59306") {
		t.Fatalf("invalid live endpoint replaced %s", st.endpoint)
	}
}

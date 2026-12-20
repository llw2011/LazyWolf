package client

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tunnel"
)

const (
	meshKeepaliveSec = 25
	// meshHandshakeFresh must exceed wireguard-go's REKEY_AFTER_TIME (120s).
	// A 2m window demoted the /32 on every rekey boundary: demote logged
	// "via hub", cleared AllowedIPs, then the new handshake immediately
	// re-promoted ("direct UDP") — a real two-minute flap on device paths.
	meshHandshakeFresh = 3 * time.Minute
	meshPromoteGrace   = 25 * time.Second
	meshFreshSlack     = 5 * time.Second
	// Allow one WireGuard retry (5s) before moving to another LAN address
	// or moving past a private cross-subnet guess to an observed mapping.
	meshLANCandidateGrace = 6 * time.Second
	// Give the peer behind a second gateway a head start. If our very
	// first datagram reaches that gateway before its outbound mapping
	// exists, the advertised port may no longer lead back to the peer.
	meshGatewayLead = 350 * time.Millisecond
)

type meshPeerCore interface {
	UpsertMeshPeer(tunnel.MeshPeer) error
	ClearMeshPeerRoute(keys.PublicKey) error
	RemoveMeshPeer(keys.PublicKey) error
	MeshPeerLive(keys.PublicKey) (time.Time, netip.AddrPort, bool)
	MeshFailure(keys.PublicKey, netip.Addr, time.Time) time.Time
	NudgeMeshPeer(keys.PublicKey)
}

type meshPeerState struct {
	name       string
	ip         netip.Addr
	pub        keys.PublicKey
	endpoint   netip.AddrPort
	candidates []netip.AddrPort
	portHint   devicecatalog.PortHint
	candIdx    int
	direct     bool // AllowedIPs /32 installed after a live handshake
	// stalePending: handshake looked stale once; /32 stays until a second
	// grace expires without a refresh (avoids tearing down during rekey).
	stalePending bool
	addedAt      time.Time // zero while no candidate is installed
	demote       *time.Timer
	punch        *time.Timer // pending first send to a possible gateway
}

func (st *meshPeerState) stopTimer() {
	if st.punch != nil {
		st.punch.Stop()
		st.punch = nil
	}
	if st.demote != nil {
		st.demote.Stop()
		st.demote = nil
	}
}

type meshController struct {
	mu     sync.Mutex
	closed bool
	states map[string]*meshPeerState // by device id
	settle *time.Timer
}

// meshSettleDelay lets a handshake finish being recorded before the mesh
// re-reads it. wireguard-go logs "Received handshake response" before it
// stores last_handshake_time, so the status event raised by that line can
// still see no handshake and promotion then waited for the next timer.
const meshSettleDelay = time.Second

func (t *Tunnel) meshInit() {
	t.mesh = &meshController{
		states: map[string]*meshPeerState{},
	}
}

func (m *meshController) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.settle != nil {
		m.settle.Stop()
		m.settle = nil
	}
	for _, st := range m.states {
		st.stopTimer()
	}
	m.states = nil
}

func meshCandidateList(p devicecatalog.Peer) []netip.AddrPort {
	cands := append([]string{}, p.Endpoints...)
	if p.Endpoint != "" {
		cands = append(cands, p.Endpoint)
	}
	// Catalog endpoints are already filtered for this viewer (including
	// same-site private addresses across /24s). Do not re-apply SameLAN24.
	return devicecatalog.CatalogPunchEndpoints(cands)
}

// applyMeshPeers configures other devices as WireGuard peers and prefers a
// direct UDP path (hole punch via keepalives) when a usable endpoint exists.
// Path checks are event-driven: handshake status changes, network changes,
// catalog peer updates, and one-shot demote timers. There is no poll ticker.
//
// AllowedIPs /32 is installed only after a fresh handshake. Until then the
// peer exists for keepalives only and device traffic stays on the hub
// (including over relay-tls when UDP to the server is blocked). Installing
// the /32 early black-holes dials while the punch is still incomplete.
func (t *Tunnel) applyMeshPeers(peers []devicecatalog.Peer) {
	core := t.core.Load()
	if core == nil || t.mesh == nil {
		return
	}
	t.mesh.mu.Lock()
	defer t.mesh.mu.Unlock()
	if t.mesh.closed {
		return
	}
	t.applyMeshPeersLocked(core, peers)
}

func (t *Tunnel) applyMeshPeersLocked(core meshPeerCore, peers []devicecatalog.Peer) {
	want := map[string]devicecatalog.Peer{}
	for _, p := range ParseMeshPeers(peers) {
		want[p.ID] = p
	}
	// Never carry a previous peer's timer or route over a key/IP change.
	for id, st := range t.mesh.states {
		if p, ok := want[id]; ok && p.PublicKey == st.pub.String() && p.TunnelIP == st.ip.String() {
			continue
		}
		st.stopTimer()
		_ = core.RemoveMeshPeer(st.pub)
		delete(t.mesh.states, id)
		t.opt.logf("client: mesh peer %s (%s) removed", st.name, st.ip)
	}
	for _, p := range want {
		pub, err := keys.ParsePublicKey(p.PublicKey)
		if err != nil || pub.IsZero() {
			continue
		}
		ip, err := netip.ParseAddr(p.TunnelIP)
		if err != nil || !ip.Is4() || ip == t.self {
			continue
		}
		ip = ip.Unmap()
		cands := meshCandidateList(p)
		st, ok := t.mesh.states[p.ID]
		if !ok {
			st = &meshPeerState{name: p.Name, ip: ip, pub: pub}
			t.mesh.states[p.ID] = st
		} else {
			st.name = p.Name
		}
		if len(cands) == 0 {
			// A peer with no candidates cannot promote. Do not keep
			// answering its direct handshakes: the other side may still
			// have a candidate and reject our traffic from the hub.
			st.stopTimer()
			if len(st.candidates) > 0 {
				if err := core.RemoveMeshPeer(st.pub); err != nil {
					t.opt.logf("mesh: withdraw %s: %v", st.ip, err)
					if st.direct {
						t.clearMeshRouteLocked(core, st)
					}
					st.addedAt = time.Time{}
					continue // keep candidates so a repeated withdrawal retries
				}
			}
			st.direct, st.stalePending = false, false
			st.candidates = nil
			st.portHint = devicecatalog.PortHint{}
			st.candIdx = 0
			st.endpoint = netip.AddrPort{}
			st.addedAt = time.Time{}
			if !ok {
				t.opt.logf("client: mesh peer %s (%s) via hub until punchable endpoint known", st.name, st.ip)
			}
			continue
		}
		cands = st.portHint.Candidates(cands)
		if slices.Equal(st.candidates, cands) && (!st.addedAt.IsZero() || st.punch != nil) {
			continue
		}
		previous := st.candidates
		st.candidates = cands
		// A catalog revision that only reorders or adds addresses must
		// not disrupt an established path or restart its handshake clock.
		if st.direct && !st.addedAt.IsZero() {
			if idx := devicecatalog.ConfirmedCandidateIndex(cands, previous, st.candIdx, st.endpoint); idx >= 0 {
				st.candIdx = idx
				continue
			}
		}
		if !st.direct && !st.addedAt.IsZero() && cands[0] == st.endpoint {
			// Additional fallback candidates do not invalidate the current
			// probe. Resume a completed round if there is a new alternative.
			st.candIdx = 0
			if st.demote == nil && len(cands) > 1 {
				t.armMeshDemoteLocked(st)
			}
			continue
		}
		if possiblePrivateMapping(cands) {
			t.deferGatewayPunchLocked(core, st)
		} else {
			t.tryMeshCandidateLocked(core, st, 0)
		}
	}
}

// Only stagger matching ports on distinct private addresses. This includes
// a learned gateway paired with the newly reported inside address. Single
// LAN addresses and Internet candidates continue to start immediately.
func possiblePrivateMapping(cands []netip.AddrPort) bool {
	if len(cands) < 2 || !cands[0].Addr().IsPrivate() {
		return false
	}
	for _, other := range cands[1:] {
		if other.Port() == cands[0].Port() && other.Addr() != cands[0].Addr() && other.Addr().IsPrivate() {
			return true
		}
	}
	return false
}

func (t *Tunnel) deferGatewayPunchLocked(core meshPeerCore, st *meshPeerState) {
	st.stopTimer()
	scheduled := time.Now()
	st.addedAt = time.Time{}
	if st.direct && !t.clearMeshRouteLocked(core, st) {
		t.tryMeshCandidateLocked(core, st, 0)
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(meshGatewayLead, func() {
		t.mesh.mu.Lock()
		defer t.mesh.mu.Unlock()
		if t.mesh.closed || st.punch != timer || (t.ctx != nil && t.ctx.Err() != nil) {
			return
		}
		// A roaming peer may have already authenticated from exactly
		// the new address during this window. Do not discard that proof
		// and wait for another handshake behind the rekey rate limit.
		if hs, ep, ok := core.MeshPeerLive(st.pub); ok && ep == st.candidates[0] && meshHandshakeConfirmsEndpoint(hs, scheduled) {
			st.punch = nil
			st.candIdx, st.endpoint, st.addedAt = 0, ep, scheduled
			t.reconcileMeshPeerLocked(core, st, nil)
			if st.direct {
				return
			}
		}
		t.tryMeshCandidateLocked(core, st, 0)
	})
	st.punch = timer
}

func (t *Tunnel) clearMeshRouteLocked(core meshPeerCore, st *meshPeerState) bool {
	if err := core.ClearMeshPeerRoute(st.pub); err != nil {
		t.opt.logf("client: mesh demote %s: %v", st.ip, err)
		return false
	}
	st.direct = false
	st.stalePending = false
	return true
}

// tryMeshCandidateLocked leaves device traffic on the hub until this
// candidate has a handshake of its own. An unchanged catalog can retry a
// failed UAPI write (zero addedAt), but never rewrites a working peer.
func (t *Tunnel) tryMeshCandidateLocked(core meshPeerCore, st *meshPeerState, idx int) {
	st.stopTimer()
	st.candIdx = idx
	st.endpoint = st.candidates[idx]
	st.addedAt = time.Time{}
	started := time.Now()
	if err := core.UpsertMeshPeer(tunnel.MeshPeer{
		PublicKey: st.pub,
		Endpoint:  st.endpoint,
		Keepalive: meshKeepaliveSec,
	}); err != nil {
		t.opt.logf("client: mesh peer %s (%s): %v", st.name, st.ip, err)
		if st.direct {
			t.clearMeshRouteLocked(core, st)
		}
		return
	}
	st.direct = false
	st.stalePending = false
	st.addedAt = started
	core.NudgeMeshPeer(st.pub)
	t.armMeshDemoteLocked(st)
	t.opt.logf("client: mesh peer %s (%s) via %s (hole punch)", st.name, st.ip, st.endpoint)
}

func (t *Tunnel) armMeshDemoteLocked(st *meshPeerState) {
	t.armMeshTimerLocked(st, meshCandidateGrace(st))
}

// meshCandidateGrace is the one-shot wait before an unconfirmed candidate is
// abandoned. Give an off-subnet private guess one WireGuard retry before
// trying another path, including the actual port seen by the hub.
func meshCandidateGrace(st *meshPeerState) time.Duration {
	if !st.direct && st.candIdx >= 0 && st.candIdx < len(st.candidates)-1 {
		local, _ := localAddrs()
		addr := st.candidates[st.candIdx].Addr()
		if addr.IsPrivate() && (!sameLANAddr(addr, local) || nextSameLANCandidate(st.candidates, st.candIdx, local) >= 0) {
			return meshLANCandidateGrace
		}
	}
	return meshPromoteGrace
}

// meshHandshakeConfirmsEndpoint reports whether hs was recorded after we
// aimed keepalives at the current candidate (addedAt). A previous session's
// last_handshake_time stays inside meshHandshakeFresh across a UDP port or
// address change and would otherwise install /32 on the new endpoint before
// any packet from that endpoint has authenticated.
func meshHandshakeConfirmsEndpoint(hs, addedAt time.Time) bool {
	if hs.IsZero() || addedAt.IsZero() {
		return false
	}
	// Both timestamps come from the local clock. Allowing a skew here
	// re-used a previous handshake across fast catalog changes.
	return !hs.Before(addedAt)
}

func sameLANAddr(a netip.Addr, local []netip.Addr) bool {
	if !a.IsPrivate() {
		return false
	}
	for _, l := range local {
		if devicecatalog.SameLAN24(l, a) {
			return true
		}
	}
	return false
}

// nextSameLANCandidate returns the index of the next candidate after idx that
// is on the same LAN, when the current candidate is itself on the same LAN;
// otherwise -1.
func nextSameLANCandidate(cands []netip.AddrPort, idx int, local []netip.Addr) int {
	if idx < 0 || idx >= len(cands) || !sameLANAddr(cands[idx].Addr(), local) {
		return -1
	}
	for i := idx + 1; i < len(cands); i++ {
		if sameLANAddr(cands[i].Addr(), local) {
			return i
		}
	}
	return -1
}

// adoptLiveEndpointLocked records the endpoint wireguard-go currently uses
// for the peer. WireGuard moves it to the source address of the peer's
// authenticated packets, so when the peer answers from another of its LAN
// addresses, that address is the one to keep and to resume from.
func adoptLiveEndpointLocked(st *meshPeerState, ep netip.AddrPort) {
	if !ep.IsValid() || !devicecatalog.Punchable(ep) || ep == st.endpoint {
		return
	}
	st.endpoint = ep
	for i, c := range st.candidates {
		if c == ep {
			st.candIdx = i
			return
		}
	}
}

// armMeshFreshWatchLocked schedules the next staleness check for an already
// direct peer near when its last handshake would fall outside
// meshHandshakeFresh. Avoids polling every meshPromoteGrace while healthy.
func (t *Tunnel) armMeshFreshWatchLocked(st *meshPeerState, hs time.Time) {
	d := meshHandshakeFresh - time.Since(hs) + meshFreshSlack
	if d < meshPromoteGrace {
		d = meshPromoteGrace
	}
	t.armMeshTimerLocked(st, d)
}

func (t *Tunnel) armMeshTimerLocked(st *meshPeerState, d time.Duration) {
	st.stopTimer()
	var timer *time.Timer
	timer = time.AfterFunc(d, func() {
		t.mesh.mu.Lock()
		defer t.mesh.mu.Unlock()
		if core := t.core.Load(); core != nil {
			t.reconcileMeshPeerLocked(core, st, timer)
		}
	})
	st.demote = timer
}

func (t *Tunnel) promoteMeshPeerLocked(core meshPeerCore, st *meshPeerState) bool {
	mp := tunnel.MeshPeer{
		PublicKey:   st.pub,
		AllowedIP:   netip.PrefixFrom(st.ip, 32),
		ConfirmOnly: true,
		Endpoint:    st.endpoint,
		Keepalive:   meshKeepaliveSec,
	}
	if err := core.UpsertMeshPeer(mp); err != nil {
		t.opt.logf("client: mesh promote %s: %v", st.ip, err)
		return false
	}
	st.direct = true
	t.opt.logf("client: mesh peer %s (%s) direct UDP via %s", st.name, st.ip, st.endpoint)
	return true
}

// onMeshEvent runs after a WireGuard handshake/status change or network event.
func (t *Tunnel) onMeshEvent() {
	core := t.core.Load()
	if core == nil || t.mesh == nil {
		return
	}
	t.mesh.mu.Lock()
	defer t.mesh.mu.Unlock()
	if t.mesh.closed {
		return
	}
	for _, st := range t.mesh.states {
		t.reconcileMeshPeerLocked(core, st, nil)
	}
	t.armMeshSettleLocked()
}

// Status events (fired == nil) can confirm a handshake immediately. Only
// the current one-shot timer can abandon a candidate or end a rekey grace.
func (t *Tunnel) reconcileMeshPeerLocked(core meshPeerCore, st *meshPeerState, fired *time.Timer) {
	if fired != nil {
		// Stop cannot cancel a callback that is already waiting on mesh.mu.
		if st.demote != fired {
			return
		}
		st.demote = nil
	}
	if len(st.candidates) == 0 || st.addedAt.IsZero() || (t.ctx != nil && t.ctx.Err() != nil) {
		return
	}
	hs, ep, ok := core.MeshPeerLive(st.pub)
	if st.direct {
		if since := core.MeshFailure(st.pub, st.ip, hs); !since.IsZero() {
			if !t.clearMeshRouteLocked(core, st) {
				return
			}
			st.stopTimer()
			st.addedAt = since
			if st.candIdx+1 < len(st.candidates) {
				t.armMeshDemoteLocked(st)
			}
			t.opt.logf("client: mesh peer %s (%s) via hub (direct challenge timed out)", st.name, st.ip)
			return
		}
	}
	if ok && meshHandshakeConfirmsEndpoint(hs, st.addedAt) && time.Since(hs) <= meshHandshakeFresh {
		adoptLiveEndpointLocked(st, ep)
		st.portHint.Learn(st.endpoint, st.candidates)
		st.stalePending = false
		if !st.direct {
			if !t.promoteMeshPeerLocked(core, st) {
				return
			}
			// Nudge once after promotion, never on every keepalive.
			core.NudgeMeshPeer(st.pub)
		}
		t.armMeshFreshWatchLocked(st, hs)
		return
	}
	if fired == nil {
		return
	}
	if st.candIdx+1 < len(st.candidates) {
		t.tryMeshCandidateLocked(core, st, nextCandidateIdx(st))
		return
	}
	if st.direct {
		// A rekey can be in flight. Other peers' status events must not
		// shorten this grace or allow a stalled path to stay direct forever.
		if !st.stalePending {
			st.stalePending = true
			core.NudgeMeshPeer(st.pub)
			t.armMeshDemoteLocked(st)
			return
		}
		if !t.clearMeshRouteLocked(core, st) {
			return
		}
	}
	// Persistent keepalives can still establish a new direct handshake
	// while device traffic uses the hub.
	// Do not re-arm a timer just to observe another failed punch.
	t.opt.logf("client: mesh peer %s (%s) via hub (no direct handshake yet)", st.name, st.ip)
	core.NudgeMeshPeer(st.pub)
}

// UpdateMeshPeers applies a catalog peer snapshot pushed over the event stream.
func (t *Tunnel) UpdateMeshPeers(peers []devicecatalog.Peer) {
	if t == nil || !t.opt.Enhanced {
		return
	}
	t.applyMeshPeers(peers)
}

// ParseMeshPeers turns catalog peers into ones with usable keys (skips bad rows).
func ParseMeshPeers(peers []devicecatalog.Peer) []devicecatalog.Peer {
	out := make([]devicecatalog.Peer, 0, len(peers))
	for _, p := range peers {
		if _, err := keys.ParsePublicKey(p.PublicKey); err != nil {
			continue
		}
		if _, err := netip.ParseAddr(p.TunnelIP); err != nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

// nextCandidateIdx picks the candidate to try after the current one failed.
// When the current candidate is on the same LAN and a later same-LAN
// candidate exists, that one is tried before any public candidate.
func nextCandidateIdx(st *meshPeerState) int {
	local, _ := localAddrs()
	if n := nextSameLANCandidate(st.candidates, st.candIdx, local); n >= 0 {
		return n
	}
	return st.candIdx + 1
}

// armMeshSettleLocked schedules one re-read of mesh handshakes shortly after
// a WireGuard status event. It is a one-shot timer; it does not re-arm itself.
func (t *Tunnel) armMeshSettleLocked() {
	if t.mesh.closed || t.mesh.settle != nil {
		return
	}
	t.mesh.settle = time.AfterFunc(meshSettleDelay, func() {
		t.mesh.mu.Lock()
		defer t.mesh.mu.Unlock()
		t.mesh.settle = nil
		if core := t.core.Load(); core != nil && !t.mesh.closed {
			for _, st := range t.mesh.states {
				t.reconcileMeshPeerLocked(core, st, nil)
			}
		}
	})
}

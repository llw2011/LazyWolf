package lwmobile

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tunnel"
)

const (
	meshKeepaliveSec      = 25
	meshHandshakeFresh    = 3 * time.Minute
	meshPromoteGrace      = 25 * time.Second
	meshFreshSlack        = 5 * time.Second
	meshLANCandidateGrace = 6 * time.Second
	meshSettleDelay       = time.Second
)

type meshPeerState struct {
	name       string
	ip         netip.Addr
	pub        keys.PublicKey
	endpoint   netip.AddrPort
	advertised []netip.AddrPort // original catalog, without inferred translations
	candidates []netip.AddrPort
	portHint   devicecatalog.PortHint
	candIdx    int
	direct     bool // AllowedIPs /32 installed after a live handshake
	// stalePending: handshake looked stale once; /32 stays until a second
	// grace expires without a refresh (avoids tearing down during rekey).
	stalePending bool
	addedAt      time.Time // zero while no candidate is installed
	demote       *time.Timer
}

func (st *meshPeerState) stopTimer() {
	if st.demote != nil {
		st.demote.Stop()
		st.demote = nil
	}
}

// Each controller belongs to one tunnel. Its callbacks never look up the
// engine's current session: a late event must not reach a replacement core.
type meshController struct {
	mu              sync.Mutex
	core            core
	closed          bool
	self            netip.Addr
	physical        *tunnel.PushNet // immutable source shared with the endpoint manager
	local           []netip.Addr
	networkRevision uint64
	logf            func(string, ...any)
	changed         chan struct{}
	pending         []devicecatalog.Peer
	states          map[string]*meshPeerState
	settle          *time.Timer
}

func (m *meshController) meshLogf(format string, args ...any) {
	if m.logf != nil {
		m.logf(format, args...)
	}
}

func (m *meshController) attach(c core) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.core = c
	m.states = make(map[string]*meshPeerState)
	m.applyMeshPeersLocked(m.pending)
	m.pending = nil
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
	m.pending = nil
	m.states = nil
	m.local = nil
	m.core = nil
}

// A StatusSink runs on WireGuard goroutines. Only signal here, never wait
// for the mesh lock or call back into WireGuard from its own status hook.
func (m *meshController) notify() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

func (m *meshController) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.changed:
			m.onMeshEvent()
		}
	}
}

// ConfigureMeshPeers is retained for JNI compatibility. Raw peer grants
// are not supported on an Android VpnService.
func ConfigureMeshPeers(peersJSON string) error {
	return std.configureMeshPeers(peersJSON)
}

func (e *engine) configureMeshPeers(peersJSON string) error {
	peers, err := parseMeshPeersJSON(peersJSON)
	if err != nil {
		return err
	}
	if !e.d.meshLab {
		if len(peers) != 0 {
			return newErr(CodeProfile, "device peers are not available on this client")
		}
		return nil
	}
	e.mu.Lock()
	s := e.s
	if s == nil {
		e.initialPeers = peers
	}
	e.mu.Unlock()
	if s == nil {
		return nil
	}
	m := &s.mesh
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	if m.core == nil {
		// Start can return before the tunnel exists. Keep only the latest
		// snapshot, including an explicit empty one, until attach consumes it.
		m.pending = peers
		return nil
	}
	m.applyMeshPeersLocked(peers)
	return nil
}

func meshPeerKey(p devicecatalog.Peer) string {
	if p.ID != "" {
		return p.ID
	}
	if p.TunnelIP != "" {
		return "ip:" + p.TunnelIP
	}
	return "pk:" + p.PublicKey
}

func meshCandidateList(p devicecatalog.Peer) []netip.AddrPort {
	cands := append([]string{}, p.Endpoints...)
	if p.Endpoint != "" {
		cands = append(cands, p.Endpoint)
	}
	return devicecatalog.CatalogPunchEndpoints(cands)
}

func (m *meshController) applyMeshPeersLocked(peers []devicecatalog.Peer) {
	m.refreshPhysicalLocked()
	want := map[string]devicecatalog.Peer{}
	for _, p := range peers {
		if _, err := keys.ParsePublicKey(p.PublicKey); err != nil {
			continue
		}
		if _, err := netip.ParseAddr(p.TunnelIP); err != nil {
			continue
		}
		want[meshPeerKey(p)] = p
	}
	for id, st := range m.states {
		if p, ok := want[id]; ok && p.PublicKey == st.pub.String() && p.TunnelIP == st.ip.String() {
			continue
		}
		st.stopTimer()
		_ = m.core.RemoveMeshPeer(st.pub)
		delete(m.states, id)
		m.meshLogf("lazywolf: mesh peer %s (%s) removed", st.name, st.ip)
	}
	for id, p := range want {
		pub, err := keys.ParsePublicKey(p.PublicKey)
		if err != nil || pub.IsZero() {
			continue
		}
		ip, err := netip.ParseAddr(p.TunnelIP)
		if err != nil || !ip.Is4() {
			continue
		}
		ip = ip.Unmap()
		if ip == m.self {
			continue
		}
		cands := meshCandidateList(p)
		st, ok := m.states[id]
		if !ok {
			st = &meshPeerState{name: p.Name, ip: ip, pub: pub}
			m.states[id] = st
		} else {
			st.name = p.Name
		}
		if !ok && len(cands) == 0 {
			m.meshLogf("lazywolf: mesh peer %s (%s) via hub until punchable endpoint known", st.name, st.ip)
		}
		st.advertised = cands
		m.applyMeshCandidatesLocked(st)
	}
}

// NetworkChanged carries meaningful network revisions even if Android gave
// the replacement network the same address. Only a new handshake may teach
// us a translation there. A plain, confirmed path can survive a DNS-only
// event; a changed address set always calls for fresh proof.
func (m *meshController) refreshPhysicalLocked() bool {
	if m.closed || m.physical == nil {
		return false
	}
	local, rev := m.physicalSnapshot()
	changed := !slices.Equal(m.local, local)
	if rev == m.networkRevision && !changed {
		return false
	}
	m.local, m.networkRevision = local, rev
	for _, st := range m.states {
		if changed || st.portHint != (devicecatalog.PortHint{}) || !slices.Contains(st.advertised, st.endpoint) {
			st.addedAt = time.Time{}
		}
		st.portHint = devicecatalog.PortHint{}
	}
	return true
}

func (m *meshController) reconcilePhysicalLocked() {
	if m.refreshPhysicalLocked() {
		for _, st := range m.states {
			m.applyMeshCandidatesLocked(st)
		}
	}
}

func (m *meshController) applyMeshCandidatesLocked(st *meshPeerState) {
	cands := st.advertised
	if m.physical != nil && len(m.local) == 0 {
		// No usable physical address. Preserve only the catalog so the
		// next network event can restart without an old NAT mapping.
		cands = nil
	}
	if len(cands) == 0 {
		// A peer with no candidates cannot promote. Do not keep
		// answering its direct handshakes: the other side may still
		// have a candidate and reject our traffic from the hub.
		st.stopTimer()
		if len(st.candidates) > 0 {
			if err := m.core.RemoveMeshPeer(st.pub); err != nil {
				m.meshLogf("mesh: withdraw %s: %v", st.ip, err)
				if st.direct {
					m.clearMeshRouteLocked(st)
				}
				st.addedAt = time.Time{}
				return // keep candidates so a repeated withdrawal retries
			}
		}
		st.direct, st.stalePending = false, false
		st.candidates = nil
		st.portHint = devicecatalog.PortHint{}
		st.candIdx = 0
		st.endpoint = netip.AddrPort{}
		st.addedAt = time.Time{}
		return
	}
	cands = st.portHint.Candidates(cands)
	if slices.Equal(st.candidates, cands) && !st.addedAt.IsZero() {
		return
	}
	previous := st.candidates
	st.candidates = cands
	// A catalog revision that only reorders or adds addresses must
	// not disrupt an established path or restart its handshake clock.
	if st.direct && !st.addedAt.IsZero() {
		if idx := devicecatalog.ConfirmedCandidateIndex(cands, previous, st.candIdx, st.endpoint); idx >= 0 {
			st.candIdx = idx
			return
		}
	}
	if !st.direct && !st.addedAt.IsZero() && cands[0] == st.endpoint {
		// Additional fallback candidates do not invalidate the current
		// probe. Resume a completed round if there is a new alternative.
		st.candIdx = 0
		if st.demote == nil && len(cands) > 1 {
			m.armMeshDemoteLocked(st)
		}
		return
	}
	m.tryMeshCandidateLocked(st, 0)
}

func (m *meshController) clearMeshRouteLocked(st *meshPeerState) bool {
	if err := m.core.ClearMeshPeerRoute(st.pub); err != nil {
		m.meshLogf("lazywolf: mesh demote %s: %v", st.ip, err)
		return false
	}
	st.direct = false
	st.stalePending = false
	return true
}

// tryMeshCandidateLocked leaves device traffic on the hub until this
// candidate has a handshake of its own. An unchanged catalog can retry a
// failed UAPI write (zero addedAt), but never rewrites a working peer.
func (m *meshController) tryMeshCandidateLocked(st *meshPeerState, idx int) {
	st.stopTimer()
	st.candIdx = idx
	st.endpoint = st.candidates[idx]
	st.addedAt = time.Time{}
	started := time.Now()
	if err := m.core.UpsertMeshPeer(tunnel.MeshPeer{
		PublicKey: st.pub,
		Endpoint:  st.endpoint,
		Keepalive: meshKeepaliveSec,
	}); err != nil {
		m.meshLogf("lazywolf: mesh peer %s (%s): %v", st.name, st.ip, err)
		if st.direct {
			m.clearMeshRouteLocked(st)
		}
		return
	}
	st.direct = false
	st.stalePending = false
	st.addedAt = started
	m.core.NudgeMeshPeer(st.pub)
	m.armMeshDemoteLocked(st)
	m.meshLogf("lazywolf: mesh peer %s (%s) via %s (hole punch)", st.name, st.ip, st.endpoint)
}

func (m *meshController) armMeshDemoteLocked(st *meshPeerState) {
	m.armMeshTimerLocked(st, meshCandidateGrace(st, m.local))
}

func meshCandidateGrace(st *meshPeerState, local []netip.Addr) time.Duration {
	if !st.direct && st.candIdx >= 0 && st.candIdx < len(st.candidates)-1 {
		addr := st.candidates[st.candIdx].Addr()
		if addr.IsPrivate() && (!sameLANAddr(addr, local) || nextSameLANCandidate(st.candidates, st.candIdx, local) >= 0) {
			return meshLANCandidateGrace
		}
	}
	return meshPromoteGrace
}

func meshHandshakeConfirmsEndpoint(hs, addedAt time.Time) bool {
	if hs.IsZero() || addedAt.IsZero() {
		return false
	}
	// Both timestamps come from this device. Even a recent handshake can
	// belong to the previous address if the catalog changed quickly.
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

func (m *meshController) armMeshFreshWatchLocked(st *meshPeerState, hs time.Time) {
	d := meshHandshakeFresh - time.Since(hs) + meshFreshSlack
	if d < meshPromoteGrace {
		d = meshPromoteGrace
	}
	m.armMeshTimerLocked(st, d)
}

func (m *meshController) armMeshTimerLocked(st *meshPeerState, d time.Duration) {
	st.stopTimer()
	var timer *time.Timer
	timer = time.AfterFunc(d, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if st.demote == timer {
			m.reconcilePhysicalLocked()
			m.reconcileMeshPeerLocked(st, timer)
		}
	})
	st.demote = timer
}

func (m *meshController) promoteMeshPeerLocked(st *meshPeerState) bool {
	mp := tunnel.MeshPeer{
		PublicKey:   st.pub,
		AllowedIP:   netip.PrefixFrom(st.ip, 32),
		ConfirmOnly: true,
		Endpoint:    st.endpoint,
		Keepalive:   meshKeepaliveSec,
	}
	if err := m.core.UpsertMeshPeer(mp); err != nil {
		m.meshLogf("lazywolf: mesh promote %s: %v", st.ip, err)
		return false
	}
	st.direct = true
	m.meshLogf("lazywolf: mesh peer %s (%s) direct UDP via %s", st.name, st.ip, st.endpoint)
	return true
}

func (m *meshController) onMeshEvent() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.core == nil || len(m.states) == 0 {
		return
	}
	m.reconcileLocked()
	// WireGuard logs the response before storing the handshake timestamp.
	if m.settle == nil {
		m.settle = time.AfterFunc(meshSettleDelay, func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.settle = nil
			m.reconcileLocked()
		})
	}
}

func (m *meshController) reconcileLocked() {
	m.reconcilePhysicalLocked()
	for _, st := range m.states {
		m.reconcileMeshPeerLocked(st, nil)
	}
}

// Status events (fired == nil) can confirm a handshake immediately. Only
// the current one-shot timer can abandon a candidate or end a rekey grace.
func (m *meshController) reconcileMeshPeerLocked(st *meshPeerState, fired *time.Timer) {
	if fired != nil {
		// Stop cannot cancel a callback that is already waiting on mesh.mu.
		if st.demote != fired {
			return
		}
		st.demote = nil
	}
	if len(st.candidates) == 0 || st.addedAt.IsZero() || m.closed {
		return
	}
	hs, ep, ok := m.core.MeshPeerLive(st.pub)
	if st.direct {
		if since := m.core.MeshFailure(st.pub, st.ip, hs); !since.IsZero() {
			if !m.clearMeshRouteLocked(st) {
				return
			}
			st.stopTimer()
			st.addedAt = since
			if st.candIdx+1 < len(st.candidates) {
				m.armMeshDemoteLocked(st)
			}
			m.meshLogf("lazywolf: mesh peer %s (%s) via hub (direct challenge timed out)", st.name, st.ip)
			return
		}
	}
	if ok && meshHandshakeConfirmsEndpoint(hs, st.addedAt) && time.Since(hs) <= meshHandshakeFresh {
		adoptLiveEndpointLocked(st, ep)
		st.portHint.Learn(st.endpoint, st.advertised)
		st.stalePending = false
		if !st.direct {
			if !m.promoteMeshPeerLocked(st) {
				return
			}
			// Nudge once after promotion, never on every keepalive.
			m.core.NudgeMeshPeer(st.pub)
		}
		m.armMeshFreshWatchLocked(st, hs)
		return
	}
	if fired == nil {
		return
	}
	if st.candIdx+1 < len(st.candidates) {
		m.tryMeshCandidateLocked(st, nextCandidateIdx(st, m.local))
		return
	}
	if st.direct {
		// A rekey can be in flight. Other peers' status events must not
		// shorten this grace or allow a stalled path to stay direct forever.
		if !st.stalePending {
			st.stalePending = true
			m.core.NudgeMeshPeer(st.pub)
			m.armMeshDemoteLocked(st)
			return
		}
		if !m.clearMeshRouteLocked(st) {
			return
		}
	}
	// Persistent keepalives can still establish a new direct handshake
	// while device traffic uses the hub.
	// Do not re-arm a timer just to observe another failed punch.
	m.meshLogf("lazywolf: mesh peer %s (%s) via hub (no direct handshake yet)", st.name, st.ip)
	m.core.NudgeMeshPeer(st.pub)
}

func nextCandidateIdx(st *meshPeerState, local []netip.Addr) int {
	if n := nextSameLANCandidate(st.candidates, st.candIdx, local); n >= 0 {
		return n
	}
	return st.candIdx + 1
}

func parseMeshPeersJSON(raw string) ([]devicecatalog.Peer, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil, nil
	}
	var peers []devicecatalog.Peer
	if err := json.Unmarshal([]byte(raw), &peers); err == nil {
		return peers, nil
	}
	var plan EnhancedPlan
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		return nil, errorf(CodeProfile, "mesh peers JSON is invalid")
	}
	return plan.Peers, nil
}

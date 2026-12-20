package engine

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Peer endpoints (the remote UDP address wireguard-go last authenticated
// a packet from) are read with in-process IpcGet only when someone asks:
// a status read, or a datagram from a UDP source address the bind has not
// seen before (new client, roaming, a client that re-opened its socket).
// There is no polling loop: wireguard-go has no handshake event hook, so
// the bind's receive path calls sourceSeen when a handshake initiation or
// transport data packet comes from an unseen source address, which
// schedules one coalesced check shortly after (the handshake needs a
// round trip to complete) and one re-check a few seconds later. The
// check logs, per peer and per run, the
// first handshake and later endpoint changes. Nothing here touches key
// material beyond what Status already does.

const (
	// endpointCheckDelay is how long after an unseen source address the
	// check runs: the handshake (initiation, response, first data packet)
	// is complete well within it on a LAN or the internet.
	endpointCheckDelay = time.Second
	// endpointRecheckDelay: one more check after the first, always (a
	// slow link or retransmitted initiation, or a second device that
	// completes its handshake a little later than the one that triggered
	// the check: its new source may have arrived while the check was
	// already pending, so it relies on this one).
	endpointRecheckDelay = 5 * time.Second
)

// Catalog listeners need every observed change even when logging is limited.
type watchedEndpoint struct {
	observed netip.AddrPort
	logged   netip.AddrPort
}

type peerWatch struct {
	mu        sync.Mutex
	endpoints map[string]watchedEndpoint // device ID -> endpoint history for this run
	change    denyLimiter                // endpoint-change lines, one per device per minute
	pending   atomic.Bool                // a check is scheduled

	// delays for tests; zero means endpointCheckDelay / endpointRecheckDelay
	checkDelay, recheckDelay time.Duration
}

// schedule runs check once after the check delay and once more after the
// recheck delay, unless a check is already pending (then that one covers
// this trigger too). Both are one-shot timers: nothing runs while no new
// source addresses arrive. check is skipped once ctx is done.
func (w *peerWatch) schedule(ctx context.Context, check func() int) {
	if !w.pending.CompareAndSwap(false, true) {
		return
	}
	first, again := w.checkDelay, w.recheckDelay
	if first <= 0 {
		first = endpointCheckDelay
	}
	if again <= 0 {
		again = endpointRecheckDelay
	}
	time.AfterFunc(first, func() {
		w.pending.Store(false)
		if ctx.Err() != nil {
			return
		}
		check()
		time.AfterFunc(again, func() {
			if ctx.Err() == nil {
				check()
			}
		})
	})
}

// sourceSeen is called from the bind's receive path (one goroutine) for a
// datagram from a source address not seen before. It never blocks.
func (e *Engine) sourceSeen(netip.AddrPort) {
	e.watch.schedule(e.ctx, e.checkEndpoints)
}

// checkEndpoints reads the peers once (Status logs what is new) and
// returns how many lines were logged.
func (e *Engine) checkEndpoints() int {
	_, n := e.status()
	return n
}

// observePeers logs first handshakes and endpoint changes found in a
// status read. Returns the number of lines logged.
func (e *Engine) observePeers(peers []PeerStatus) int {
	w := &e.watch
	n := 0
	endpointChanged := false
	now := time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.endpoints == nil {
		w.endpoints = map[string]watchedEndpoint{}
	}
	for _, p := range peers {
		if p.LastHandshake.IsZero() || !p.Endpoint.IsValid() {
			continue
		}
		last := w.endpoints[p.DeviceID]
		if last.observed != p.Endpoint {
			last.observed = p.Endpoint
			w.endpoints[p.DeviceID] = last
			endpointChanged = true
		}
		switch {
		case !last.logged.IsValid():
			e.cfg.logf("engine: peer %q (%s) handshake from %s", p.Name, p.TunnelIP, p.Endpoint)
		case last.logged != p.Endpoint:
			if !w.change.allow(p.DeviceID, now) {
				continue // logged on a later read, at most once a minute
			}
			e.cfg.logf("engine: peer %q (%s) endpoint changed %s -> %s", p.Name, p.TunnelIP, last.logged, p.Endpoint)
		default:
			continue
		}
		last.logged = p.Endpoint
		w.endpoints[p.DeviceID] = last
		n++
	}
	onlineChanged := e.presence.observe(peers)
	if endpointChanged && !onlineChanged {
		// Endpoint address changed while the peer stayed online: catalog
		// listeners need the new punchable address without a poll.
		e.presence.nudge()
	}
	return n
}

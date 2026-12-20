package tunnel

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"lazywolf/internal/keys"
)

// Do not infer failure from an old key or from a UDP source address. Arm
// one challenge on unanswered application traffic. Healthy and idle links
// have no recurring timer, and ordinary WireGuard rekeys remain unchanged.
const (
	meshQuiet = 1500 * time.Millisecond
	// Internet paths allow a WireGuard retry plus jitter and a WAN round trip.
	meshReplyWait = 6500 * time.Millisecond
	// On private paths a failed request and unanswered handshake are
	// sufficient to use the hub while WireGuard continues its own retries.
	meshPrivateReplyWait = 2500 * time.Millisecond
)

type pathLease struct {
	pub            keys.PublicKey
	ip             netip.Addr
	timer          *time.Timer
	sent, received time.Time
	failed         time.Time
}

type pathWatch struct {
	mu           sync.Mutex
	wg           sync.WaitGroup
	server       atomic.Pointer[device.Peer]
	active       atomic.Bool
	paths        map[netip.Addr]*pathLease
	probes       map[keys.PublicKey]*time.Timer
	owner        *Tunnel
	closed       bool
	lastConflict time.Time
}

func (w *pathWatch) init(t *Tunnel) {
	w.owner = t
	w.paths = make(map[netip.Addr]*pathLease)
	w.probes = make(map[keys.PublicKey]*time.Timer)
}

// A port update shortly after a handshake can land inside WireGuard's
// handshake cooldown. SendHandshakeInitiation then returns nil without
// starting a handshake or a retry. Give the new endpoint one chance after
// the cooldown. Promotion, replacement and revocation cancel this callback.
func (w *pathWatch) retryCandidate(pub keys.PublicKey, ep netip.AddrPort, started time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.owner == nil || w.probes[pub] != nil {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(device.RekeyTimeout+100*time.Millisecond, func() {
		w.mu.Lock()
		if w.probes[pub] != timer {
			w.mu.Unlock()
			return
		}
		w.wg.Add(1)
		w.mu.Unlock()
		defer w.wg.Done()
		hs, target, ok := w.owner.MeshPeerLive(pub)
		w.mu.Lock()
		if w.probes[pub] != timer {
			w.mu.Unlock()
			return
		}
		delete(w.probes, pub)
		w.mu.Unlock()
		if ok && hs.Before(started) && ep == target {
			if peer := w.owner.dev.LookupPeer(device.NoisePublicKey(pub)); peer != nil {
				_ = peer.SendHandshakeInitiation(false)
			}
		}
	})
	w.probes[pub] = timer
}

// Called only after the underlying route update succeeded. Replacing the
// lease invalidates callbacks already queued for the previous endpoint.
func (w *pathWatch) set(pub keys.PublicKey, prefix netip.Prefix) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.owner == nil {
		return
	}
	if timer := w.probes[pub]; timer != nil {
		timer.Stop()
		delete(w.probes, pub)
	}
	for ip, p := range w.paths {
		if p.pub == pub || ip == prefix.Addr() {
			if p.timer != nil {
				p.timer.Stop()
			}
			delete(w.paths, ip)
		}
	}
	if prefix.Addr().Is4() && prefix.Bits() == 32 {
		w.paths[prefix.Addr()] = &pathLease{pub: pub, ip: prefix.Addr()}
	}
	w.active.Store(len(w.paths) > 0)
}

func (w *pathWatch) close() {
	w.mu.Lock()
	w.closed = true
	for _, timer := range w.probes {
		timer.Stop()
	}
	w.probes = nil
	for _, p := range w.paths {
		if p.timer != nil {
			p.timer.Stop()
		}
	}
	w.paths = nil
	w.active.Store(false)
	w.mu.Unlock()
	w.wg.Wait()
}

// MeshFailure returns the minimum handshake timestamp for a failed direct
// route. Only the controller owns /32 changes. A fresh handshake wins even
// if it arrives while the failed-path notification is queued.
func (t *Tunnel) MeshFailure(pub keys.PublicKey, ip netip.Addr, hs time.Time) time.Time {
	t.mesh.mu.Lock()
	defer t.mesh.mu.Unlock()
	if p := t.mesh.paths[ip]; p != nil && p.pub == pub {
		if !hs.Before(p.failed) {
			p.failed = time.Time{}
		}
		return p.failed
	}
	return time.Time{}
}

// The peer that timed out first will send via the hub. WireGuard correctly
// drops that source while the reverse /32 still belongs to a direct peer.
// Prompt a bounded revalidation, without weakening the source check. The log
// hook has no inner source address, so only challenge quiet direct paths.
func (w *pathWatch) hubConflict() {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if now.Sub(w.lastConflict) < meshReplyWait {
		return
	}
	w.lastConflict = now
	for _, p := range w.paths {
		if p.timer == nil && p.failed.IsZero() {
			p.sent = now
			// Give normal traffic a chance to cancel the challenge. A
			// recently active peer may itself be the one that switched.
			w.arm(p, meshQuiet, time.Time{})
		}
	}
}

func (w *pathWatch) traffic(ip netip.Addr, outgoing bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	p := w.paths[ip]
	if p == nil || !p.failed.IsZero() {
		return
	}
	if !outgoing {
		p.received = time.Now()
		return
	}
	if p.timer != nil && p.sent.After(p.received) {
		return
	}
	p.sent = time.Now()
	if p.timer == nil {
		w.arm(p, meshQuiet, time.Time{})
	}
}

// Each callback either consumes a demand signal or finishes its challenge.
// Never enter WireGuard, read UAPI or notify consumers under the watch lock.
func (w *pathWatch) arm(p *pathLease, delay time.Duration, challenge time.Time) {
	p.timer = time.AfterFunc(delay, func() {
		w.mu.Lock()
		if w.paths[p.ip] != p {
			w.mu.Unlock()
			return
		}
		w.wg.Add(1)
		defer w.wg.Done()
		if challenge.IsZero() {
			if !p.sent.After(p.received) {
				p.timer = nil
				w.mu.Unlock()
				return
			}
			// A new request can arrive just before an old deadline fires.
			if remaining := meshQuiet - time.Since(p.sent); remaining > 0 {
				w.arm(p, remaining, time.Time{})
				w.mu.Unlock()
				return
			}
			w.mu.Unlock()
			hs, endpoint, _ := w.owner.MeshPeerLive(p.pub)
			w.mu.Lock()
			if w.paths[p.ip] != p {
				w.mu.Unlock()
				return
			}
			if !p.sent.After(p.received) || !hs.Before(p.sent) {
				p.timer = nil
				w.mu.Unlock()
				return
			}
			// A near-immediate probe after promotion can be suppressed
			// by WireGuard's own per-peer handshake rate limit.
			if wait := device.RekeyTimeout + 50*time.Millisecond - time.Since(hs); wait > 0 {
				w.arm(p, wait, time.Time{})
				w.mu.Unlock()
				return
			}
			start := time.Now()
			wait := meshReplyWait
			if endpoint.Addr().IsPrivate() {
				wait = meshPrivateReplyWait
			}
			w.arm(p, wait, start)
			w.mu.Unlock()
			if peer := w.owner.dev.LookupPeer(device.NoisePublicKey(p.pub)); peer != nil {
				_ = peer.SendHandshakeInitiation(false)
			}
			return
		}
		w.mu.Unlock()
		hs, _, ok := w.owner.MeshPeerLive(p.pub)
		w.mu.Lock()
		if w.paths[p.ip] != p {
			w.mu.Unlock()
			return
		}
		p.timer = nil
		if !ok || !hs.Before(challenge) || !p.received.Before(challenge) {
			w.mu.Unlock()
			return
		}
		p.failed = challenge
		w.mu.Unlock()
		w.owner.changed()
	})
}

// TUN writes have already passed WireGuard authentication and allowed-IP
// checks. Never treat an unauthenticated datagram as evidence of recovery.
type watchedTUN struct {
	tun.Device
	watch *pathWatch
}

func (d *watchedTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.Device.Read(bufs, sizes, offset)
	if !d.watch.active.Load() {
		return n, err
	}
	for i := 0; i < n; i++ {
		b := bufs[i][offset:][:sizes[i]]
		if len(b) >= 20 && b[0]>>4 == 4 {
			d.watch.traffic(netip.AddrFrom4([4]byte(b[16:20])), true)
		}
	}
	return n, err
}

func (d *watchedTUN) Write(bufs [][]byte, offset int) (int, error) {
	if !d.watch.active.Load() {
		return d.Device.Write(bufs, offset)
	}
	for _, packet := range bufs {
		b := packet[offset:]
		if len(b) >= 20 && b[0]>>4 == 4 {
			d.watch.traffic(netip.AddrFrom4([4]byte(b[12:16])), false)
		}
	}
	return d.Device.Write(bufs, offset)
}

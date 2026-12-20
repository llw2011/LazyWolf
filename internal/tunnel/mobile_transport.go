package tunnel

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// A mobile network can strand UDP or relay sockets without closing the TUN. Track
// transitions before endpoint DNS debounce, including a brief drop followed
// by the same IP. All mutable fields except op are protected by Tunnel.hsMu.
type mobileTransport struct {
	t               *Tunnel
	source          *PushNet
	resetRelay      func()
	reopen          func() error
	probe           func()
	op              sync.Mutex
	addrs           []netip.Addr
	gen             uint64
	timer           Timer
	blocked, closed bool
	exhausted       bool
}

func newMobileTransport(t *Tunnel, source *PushNet, resetRelay func()) *mobileTransport {
	addrs, _ := source.Addrs()
	return &mobileTransport{
		t: t, source: source, addrs: addrs, resetRelay: resetRelay,
		// BindUpdate reuses the original bind, including socket protection
		// and WireGuard's mark. It never replaces or releases the VPN TUN.
		reopen: func() error { return t.dev.BindUpdate() },
		probe: func() {
			if peer := t.dev.LookupPeer(device.NoisePublicKey(t.srvKey)); peer != nil {
				_ = peer.SendHandshakeInitiation(false)
			}
		},
	}
}

func (m *mobileTransport) stopLocked() {
	m.gen++
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
}

func (m *mobileTransport) close() {
	m.t.hsMu.Lock()
	m.closed = true
	m.stopLocked()
	m.t.hsMu.Unlock()
	if m.resetRelay != nil {
		// Interrupt a blocked dial before ep.close waits for the probe.
		m.resetRelay()
	}
}

func (m *mobileTransport) network() {
	t := m.t
	t.hsMu.Lock()
	next, _ := m.source.Addrs()
	// Same-address events never interrupt a healthy socket or duplicate an
	// in-flight recovery. Once all bind attempts have failed, however, even a
	// route or DNS change may signal that Android has made the link usable.
	if m.closed || (!m.exhausted && slices.Equal(next, m.addrs)) {
		t.hsMu.Unlock()
		return
	}
	m.stopLocked()
	m.addrs = next
	m.exhausted = false
	m.blocked = true
	t.connected, t.gaveUp, t.retries = false, false, 0
	if len(next) != 0 {
		m.scheduleLocked(250*time.Millisecond, 0)
	} else if m.resetRelay != nil {
		// The notification runs under the Android engine lock. Tear down
		// the stranded socket off that stack, without dialing while offline.
		m.scheduleLocked(0, 0)
	}
	t.hsMu.Unlock()
	t.changed()
}

func (m *mobileTransport) scheduleLocked(delay time.Duration, attempt int) {
	gen := m.gen
	m.timer = m.t.ep.clk.AfterFunc(delay, func() { m.run(gen, attempt) })
}

// Only bounded, event-triggered work. Do not hold hsMu across device calls:
// those calls may synchronously log and re-enter Tunnel.observe.
func (m *mobileTransport) run(gen uint64, attempt int) {
	t := m.t
	if !t.ep.enter() {
		return
	}
	defer t.ep.running.Done()
	if m.prepare(gen, attempt) {
		// A TLS dial may block. A later transition must be able to cancel it.
		m.probe()
	}
}

func (m *mobileTransport) prepare(gen uint64, attempt int) bool {
	t := m.t
	m.op.Lock()
	defer m.op.Unlock()
	t.hsMu.Lock()
	if m.closed || gen != m.gen {
		t.hsMu.Unlock()
		return false
	}
	m.timer = nil
	if attempt < 0 {
		t.hsMu.Unlock()
		return true
	}
	offline := len(m.addrs) == 0
	t.hsMu.Unlock()
	var err error
	if m.resetRelay != nil {
		m.resetRelay()
		if offline {
			return false
		}
		// Retire the old handshake index before accepting responses. This
		// also lets us send immediately after a retry on the old socket.
		if peer := t.dev.LookupPeer(device.NoisePublicKey(t.srvKey)); peer != nil {
			peer.ExpireCurrentKeypairs()
		}
	} else {
		err = m.reopen()
	}
	t.hsMu.Lock()
	if m.closed || gen != m.gen {
		t.hsMu.Unlock()
		return false
	}
	if err != nil {
		// BindUpdate closes the old sockets before opening new ones. Allow
		// a transient route or port failure to settle, then wait for an event.
		if attempt < 2 {
			m.scheduleLocked(time.Second<<attempt, attempt+1)
		} else {
			m.exhausted = true
		}
		t.hsMu.Unlock()
		t.logf("client: mobile UDP reopen failed (attempt %d)", attempt+1)
		t.changed()
		return false
	}
	m.blocked = false
	// WireGuard can silently decline an initiation during its five-second
	// cooldown. A new response, close or network change cancels this one shot.
	m.scheduleLocked(device.RekeyTimeout+100*time.Millisecond, -1)
	t.hsMu.Unlock()
	return true
}

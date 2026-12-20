package client

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"lazywolf/internal/wgnet"
)

// UDP forwards. Each forward owns one local UDP socket. Every local
// source address:port gets its own session: a netstack UDP socket
// connected to the target, so replies go back to the sender that started
// it. A session ends after UDPIdleTimeout without a datagram either way
// (a one-shot timer re-armed by each datagram, no polling), when the
// tunnel closes, or when its netstack socket fails.
const (
	// UDPIdleTimeout is the default idle limit of a UDP session.
	UDPIdleTimeout = 60 * time.Second
	// MaxUDPSessions is the default cap on live sessions per forward;
	// datagrams from a new source over the cap are dropped and counted.
	MaxUDPSessions = 256
	// MaxUDPDatagram is the largest IPv4 UDP payload; anything larger is
	// dropped and counted.
	MaxUDPDatagram = 65507
)

type udpRelay struct {
	t    *Tunnel
	fw   *forwarder
	pc   *net.UDPConn
	idle time.Duration
	max  int
	dst  tcpip.FullAddress

	mu       sync.Mutex
	sessions map[netip.AddrPort]*udpSession
	closed   bool
}

type udpSession struct {
	src   netip.AddrPort
	conn  *gonet.UDPConn
	timer *time.Timer // idle; set under udpRelay.mu
	once  sync.Once
}

func newUDPRelay(t *Tunnel, fw *forwarder, pc *net.UDPConn) *udpRelay {
	return &udpRelay{
		t: t, fw: fw, pc: pc,
		idle: t.opt.UDPIdleTimeout, max: t.opt.MaxUDPSessions,
		dst: tcpip.FullAddress{
			NIC:  clientNIC,
			Addr: tcpip.AddrFrom4(fw.Target.Addr().As4()),
			Port: fw.Target.Port(),
		},
		sessions: map[netip.AddrPort]*udpSession{},
	}
}

// readLoop relays datagrams from local senders into their sessions.
func (u *udpRelay) readLoop() {
	defer u.t.wg.Done()
	buf := make([]byte, MaxUDPDatagram+1)
	for {
		n, src, err := u.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if u.t.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if wgnet.TransientUDPError(err) {
				// An echo of an earlier ICMP error (Windows: port
				// unreachable for a reply to a sender that has gone) or
				// a size report: no datagram was lost here, so it is not
				// counted as dropped. The socket stays usable.
				continue
			}
			u.t.opt.logf("client: forward udp %s: read: %v", u.fw.Listen, err)
			return
		}
		if n > MaxUDPDatagram {
			u.drop("datagram larger than 65507 bytes")
			continue
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		s := u.session(src)
		if s == nil {
			continue
		}
		if _, err := s.conn.Write(buf[:n]); err != nil {
			// The idle timer may have just ended this session: retry once
			// on a fresh one before counting a drop.
			u.end(s)
			if s = u.session(src); s == nil {
				continue
			}
			if _, err := s.conn.Write(buf[:n]); err != nil {
				u.drop("write into the tunnel failed")
				u.end(s)
				continue
			}
		}
		s.timer.Reset(u.idle)
		u.fw.bytesUp.Add(uint64(n))
	}
}

// session returns src's session, creating it under the cap; nil means
// the datagram is dropped (counted and logged here).
func (u *udpRelay) session(src netip.AddrPort) *udpSession {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil
	}
	if s := u.sessions[src]; s != nil {
		return s
	}
	if len(u.sessions) >= u.max {
		u.fw.dropped.Add(1)
		if u.fw.rateOK(&u.fw.lastDrop) {
			u.t.opt.logf("client: forward udp %s -> %s: %d live sessions (cap); dropping datagrams from new senders until some go idle", u.fw.Listen, u.fw.Target, u.max)
		}
		return nil
	}
	c, err := gonet.DialUDP(u.t.stack, nil, &u.dst, ipv4.ProtocolNumber)
	if err != nil {
		u.fw.failed.Add(1)
		if u.t.ctx.Err() == nil {
			u.fw.logFailure(u.t.opt.logf, err)
		}
		return nil
	}
	s := &udpSession{src: src, conn: c}
	s.timer = time.AfterFunc(u.idle, func() { u.end(s) })
	u.sessions[src] = s
	u.fw.active.Add(1)
	u.fw.total.Add(1)
	// Under mu with closed false: close() has not run, so this Add comes
	// before Close's wg.Wait.
	u.t.wg.Add(1)
	go u.replies(s)
	u.t.status.changed()
	return s
}

// replies relays datagrams from the target back to the session's sender.
func (u *udpRelay) replies(s *udpSession) {
	defer u.t.wg.Done()
	defer u.end(s)
	buf := make([]byte, MaxUDPDatagram+1)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			return // closed (idle, shutdown) or the netstack socket failed
		}
		if n > MaxUDPDatagram {
			u.drop("datagram larger than 65507 bytes")
			continue
		}
		if _, err := u.pc.WriteToUDPAddrPort(buf[:n], s.src); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			u.fw.dropped.Add(1) // e.g. the local sender has gone
			continue
		}
		s.timer.Reset(u.idle)
		u.fw.bytesDown.Add(uint64(n))
	}
}

// drop counts one dropped datagram and logs at most once a minute.
func (u *udpRelay) drop(why string) {
	u.fw.dropped.Add(1)
	if u.fw.rateOK(&u.fw.lastDrop) {
		u.t.opt.logf("client: forward udp %s -> %s: dropped a datagram: %s", u.fw.Listen, u.fw.Target, why)
	}
}

// end closes s once and forgets it; its replies goroutine then returns.
func (u *udpRelay) end(s *udpSession) {
	s.once.Do(func() {
		u.mu.Lock()
		if u.sessions[s.src] == s {
			delete(u.sessions, s.src)
		}
		u.mu.Unlock()
		s.timer.Stop()
		s.conn.Close()
		u.fw.active.Add(-1)
		u.t.status.changed()
	})
}

// close stops the relay: no new sessions, the local socket and every
// session closed. The goroutines (in t.wg) return on their own.
func (u *udpRelay) close() {
	u.mu.Lock()
	u.closed = true
	live := make([]*udpSession, 0, len(u.sessions))
	for _, s := range u.sessions {
		live = append(live, s)
	}
	u.mu.Unlock()
	u.pc.Close()
	for _, s := range live {
		u.end(s)
	}
}

// liveSessions is the current session count (tests).
func (u *udpRelay) liveSessions() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.sessions)
}

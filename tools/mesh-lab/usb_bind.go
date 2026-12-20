//go:build meshlab && (windows || android)

package main

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

// Only peer datagrams carry the simulated physical IPv4/port tuple. The
// desktop side starts each generation without a remote socket. It must
// receive a packet from the phone before it can send to that socket. This
// is transport metadata only; WireGuard still authenticates the peer.
const discoveryHeader = 14 // src port, dst port, src IP, dst IP, generation

type usbDiscovery struct {
	local netip.Addr
	state atomic.Pointer[usbGeneration]
}

type usbGeneration struct {
	inside uint16 // the phone port which was actually advertised
	remote netip.AddrPort
}

func (d *usbDiscovery) encode(buf []byte) bool {
	s := d.state.Load()
	if s == nil || !s.remote.IsValid() {
		return false
	}
	binary.BigEndian.PutUint16(buf[2:], s.remote.Port())
	copy(buf[4:8], d.local.AsSlice())
	copy(buf[8:12], s.remote.Addr().AsSlice())
	binary.BigEndian.PutUint16(buf[12:], s.inside)
	return true
}

func (d *usbDiscovery) accept(buf []byte) bool {
	s := d.state.Load()
	if s == nil || len(buf) < discoveryHeader+32 || [4]byte(buf[8:12]) != d.local.As4() ||
		binary.BigEndian.Uint16(buf[12:]) != s.inside {
		return false
	}
	from := netip.AddrPortFrom(netip.AddrFrom4([4]byte(buf[4:8])), binary.BigEndian.Uint16(buf))
	if !from.Addr().IsPrivate() || from.Addr() == d.local || from.Port() < 1024 {
		return false
	}
	if s.remote.IsValid() {
		return from == s.remote
	}
	return d.state.CompareAndSwap(s, &usbGeneration{inside: s.inside, remote: from})
}

// loopBind translates exactly one simulated peer. The hub already has its
// real loopback endpoint. No other address can reach the underlying socket.
type loopBind struct {
	conn.Bind
	hub     netip.AddrPort
	peer    *leg
	virtual netip.Addr
}

func (b *loopBind) endpoint() netip.AddrPort {
	if d := b.peer.discovery; d != nil {
		if s := d.state.Load(); s != nil {
			return s.remote
		}
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(b.virtual, uint16(b.peer.remote.Load()))
}

func (b *loopBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	readers, local, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.peer.target.Store(uint32(local))
	for i, read := range readers {
		readers[i] = func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			for {
				n, err := read(bufs, sizes, eps)
				if err != nil || n == 0 {
					return n, err
				}
				// The lab uses UDPBind with a single datagram per callback.
				if n != 1 {
					return 0, conn.ErrWrongEndpointType
				}
				switch eps[0].DstToString() {
				case b.hub.String():
					return n, nil
				case b.peer.addr().String():
					ep := b.endpoint()
					if ep.Port() == 0 {
						continue
					}
					eps[0], err = b.Bind.ParseEndpoint(ep.String())
					if err != nil {
						return 0, err
					}
					return n, nil
				}
			}
		}
	}
	return readers, local, nil
}

func (b *loopBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if ep.DstToString() == b.hub.String() {
		return b.Bind.Send(bufs, ep)
	}
	want := b.endpoint()
	if want.Port() == 0 || ep.DstToString() != want.String() {
		return conn.ErrWrongEndpointType
	}
	mapped, err := b.Bind.ParseEndpoint(b.peer.addr().String())
	if err != nil {
		return err
	}
	return b.Bind.Send(bufs, mapped)
}

// Counter deltas corroborate hub counters and rule out a false-positive
// "direct" result caused by simply observing an idle hub.
func (l *link) counters() [4]uint64 {
	if l.peer == nil {
		return [4]uint64{}
	}
	return [4]uint64{l.hub.tx.Load(), l.hub.rx.Load(), l.peer.tx.Load(), l.peer.rx.Load()}
}

func (l *link) checkCounters(before [4]uint64, viaHub bool) bool {
	if l.peer == nil {
		return true
	}
	now := l.counters()
	for i := range now {
		now[i] -= before[i]
		selected := viaHub == (i < 2)
		if selected && now[i] < echoSize || !selected && now[i] > 512 {
			return false
		}
	}
	note("USB bytes tx/rx hub=%d/%d peer=%d/%d", now[0], now[1], now[2], now[3])
	return true
}

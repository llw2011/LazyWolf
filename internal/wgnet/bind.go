package wgnet

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// UDPBind is a minimal conn.Bind on one IPv4 UDP socket bound to a chosen
// address (wireguard-go's default bind always binds every address, and
// tests must stay on 127.0.0.1). One packet per call: LAN-phase traffic
// does not need GSO/batching.
type UDPBind struct {
	Addr netip.Addr // unspecified = 0.0.0.0
	// OnNewSource, if set, is called from the receive goroutine for a
	// handshake initiation (including a reconnect from a source already
	// seen) or a transport data datagram from a source address not seen
	// since the bind opened (the set is bounded; see maxSeenSources).
	// It must not block.
	// Used to notice handshakes and endpoint changes without polling.
	OnNewSource func(netip.AddrPort)
	// ListenUDP, if set, replaces net.ListenUDP when Open binds the socket.
	ListenUDP func(network string, laddr *net.UDPAddr) (*net.UDPConn, error)

	mu   sync.Mutex
	conn *net.UDPConn
	port uint16
}

var _ conn.Bind = (*UDPBind)(nil)

type udpEndpoint struct{ ap netip.AddrPort }

func (e *udpEndpoint) ClearSrc()           {}
func (e *udpEndpoint) SrcToString() string { return "" }
func (e *udpEndpoint) DstToString() string { return e.ap.String() }
func (e *udpEndpoint) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }
func (e *udpEndpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (e *udpEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *UDPBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	la := &net.UDPAddr{Port: int(port)}
	if b.Addr.IsValid() && !b.Addr.IsUnspecified() {
		la.IP = b.Addr.AsSlice()
	}
	listen := b.ListenUDP
	if listen == nil {
		listen = net.ListenUDP
	}
	c, err := listen("udp4", la)
	if err != nil {
		return nil, 0, err
	}
	TuneUDPSocket(c)
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
	b.conn = c
	b.port = uint16(c.LocalAddr().(*net.UDPAddr).Port)
	return []conn.ReceiveFunc{b.receiveFunc(c)}, b.port, nil
}

func (b *UDPBind) receiveFunc(c *net.UDPConn) conn.ReceiveFunc {
	// wireguard-go calls each ReceiveFunc from a single goroutine, so the
	// seen set needs no lock.
	var seen map[netip.AddrPort]struct{}
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, ap, err := c.ReadFromUDPAddrPort(packets[0])
			if err == nil {
				sizes[0] = n
				ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				eps[0] = &udpEndpoint{ap: ap}
				if triggersEndpointCheck(packets[0][:n]) {
					packet := packets[0][:n]
					_, known := seen[ap]
					if !known {
						if seen == nil || len(seen) >= maxSeenSources {
							seen = make(map[netip.AddrPort]struct{})
						}
						seen[ap] = struct{}{}
					}
					// A reconnect from an address already seen still starts a
					// handshake. Notify on every initiation so endpoint checks
					// can refresh; ordinary transport data only notifies once
					// per unseen source.
					initiation := len(packet) == wgInitiationSize && packet[0] == wgHandshakeInitiation
					if b.OnNewSource != nil && (!known || initiation) {
						b.OnNewSource(ap)
					}
				}
				return 1, nil
			}
			if errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			// Per-datagram errors (an ICMP "port unreachable" from a
			// client that went away, an oversized datagram) must not
			// stop the receive routine; wait for the next datagram.
			if TransientUDPError(err) {
				continue
			}
			return 0, err
		}
	}
}

// maxSeenSources bounds the bind's set of seen source addresses; it is
// reset when full (only costs one extra OnNewSource call per source).
const maxSeenSources = 256

// WireGuard message types (first byte of every datagram) and sizes.
const (
	wgHandshakeInitiation = 1
	wgTransportData       = 4
	// wgInitiationSize is the exact size of a handshake initiation.
	wgInitiationSize = 148
	// wgMinTransportSize is a transport header (16) plus the Poly1305
	// tag (16): an empty keepalive; real data is longer.
	wgMinTransportSize = 32
)

// triggersEndpointCheck reports whether a datagram from an unseen source
// may start an endpoint check: only a handshake initiation (a peer
// connecting, or reconnecting from a new socket) or transport data (a
// peer roaming, e.g. after a NAT port change). Anything else (handshake
// responses and cookie replies, which a server-side peer does not start
// with, junk or spoofed datagrams) never costs an IpcGet. Validity is
// still decided by wireguard-go; this only gates the cheap hint. Sizes
// are checked too: an initiation is exactly wgInitiationSize bytes and
// transport data at least wgMinTransportSize, so short junk that merely
// starts with 1 or 4 is ignored.
func triggersEndpointCheck(p []byte) bool {
	if len(p) == 0 {
		return false
	}
	switch p[0] {
	case wgHandshakeInitiation:
		return len(p) == wgInitiationSize
	case wgTransportData:
		return len(p) >= wgMinTransportSize
	}
	return false
}

func (b *UDPBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	err := b.conn.Close()
	b.conn = nil
	return err
}

func (b *UDPBind) SetMark(uint32) error { return nil }
func (b *UDPBind) BatchSize() int       { return 1 }

func (b *UDPBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	e, ok := ep.(*udpEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, e.ap); err != nil {
			return err
		}
	}
	return nil
}

func (b *UDPBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &udpEndpoint{ap: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

// BoundPort returns the port actually bound (0 when closed).
func (b *UDPBind) BoundPort() uint16 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return 0
	}
	return b.port
}

// UDPConn returns the underlying IPv4 UDP socket, or nil when closed.
func (b *UDPBind) UDPConn() *net.UDPConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.conn
}

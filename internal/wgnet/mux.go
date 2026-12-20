package wgnet

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

// RawUDPSocket is the subset of *net.UDPConn that PathBind uses to send
// LWRP control datagrams (PING/PUNCH) from the same socket WireGuard uses.
type RawUDPSocket interface {
	WriteToUDPAddrPort(p []byte, addr netip.AddrPort) (int, error)
}

// DataStream is the TLS leg used for relay-tls:// endpoints. A *relay.Client
// implements it: SendDATA wraps each datagram in an LWRP DATA frame and
// ReadFrame blocks for the next inbound frame. Tests may substitute a fake.
// ReadFrame must return an error matching net.ErrClosed once the stream is
// closed for good.
type DataStream interface {
	SendDATA(wgPacket []byte) error
	ReadFrame() (frameType uint8, payload []byte, err error)
}

// tlsFrameData is the LWRP TLS frame type that carries a WireGuard datagram
// (relay.FrameData). Other frame types are control frames and never reach
// WireGuard through the bind.
const tlsFrameData = 0x20

// defaultTLSMarker is reported as the source endpoint of inbound TLS DATA
// when no relay-tls:// endpoint has been parsed yet.
const defaultTLSMarker = "relay-tls://stream"

// bindSession is one Open..Close cycle of a PathBind. Closing the bind marks
// the session closed; a TLS receive routine from that cycle then returns
// net.ErrClosed, while a later Open starts a fresh session.
type bindSession struct {
	closed atomic.Bool
}

// PathBind wraps an existing conn.Bind (UDPBind or Android guardedBind)
// without changing that bind's own Send logic. Tap may consume inbound
// datagrams before WireGuard sees them. Endpoints whose string form starts
// with relay-tls:// are sent as LWRP DATA frames on a TLS stream.
//
// Path selection (direct / relay-udp / relay-tls) is owned by higher layers;
// PathBind does not infer a path from a peer address.
type PathBind struct {
	Inner conn.Bind
	Raw   RawUDPSocket
	// Tap, if set, is called for each inbound datagram before WireGuard.
	// A true return means the datagram was consumed and must not be
	// delivered to WireGuard; the receive loop reads the next one.
	Tap func(p []byte, from netip.AddrPort) bool
	// TLSDial returns a stream for relay-tls:// endpoints. Nil means those
	// endpoints cannot be sent on.
	TLSDial func() (DataStream, error)

	mu     sync.Mutex
	cond   *sync.Cond // wakes the TLS receive routine when a stream appears or the bind closes
	stream DataStream
	sess   *bindSession
	tlsEP  *tlsEndpoint // marker reported for inbound TLS DATA
	rekey  func(current func() bool)
}

var _ conn.Bind = (*PathBind)(nil)

// SetRelayReconnect installs a non-blocking hint for the owner of the
// WireGuard peer. The predicate identifies the specific replacement socket.
func (b *PathBind) SetRelayReconnect(fn func(current func() bool)) {
	b.mu.Lock()
	b.rekey = fn
	b.mu.Unlock()
}

const relayTLSPrefix = "relay-tls://"

type tlsEndpoint struct {
	raw string // full endpoint string, including the prefix
}

func (e *tlsEndpoint) ClearSrc()           {}
func (e *tlsEndpoint) SrcToString() string { return "" }
func (e *tlsEndpoint) DstToString() string { return e.raw }
func (e *tlsEndpoint) DstToBytes() []byte  { return []byte(e.raw) }
func (e *tlsEndpoint) DstIP() netip.Addr   { return netip.Addr{} }
func (e *tlsEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// Open opens the inner bind and wraps every receive function with Tap.
func (b *PathBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.Inner == nil {
		return nil, 0, errors.New("wgnet: PathBind.Inner is nil")
	}
	fns, actual, err := b.Inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	out := make([]conn.ReceiveFunc, 0, len(fns)+1)
	for _, fn := range fns {
		out = append(out, b.wrapReceive(fn))
	}
	b.mu.Lock()
	sess := &bindSession{}
	b.sess = sess
	s := b.stream
	b.mu.Unlock()
	// The previous cycle's receive routines have returned (wireguard-go
	// closes the bind and waits before reopening), so an earlier Interrupt
	// can be cleared for this cycle.
	if c, ok := s.(interface{ ClearInterrupt() }); ok {
		c.ClearInterrupt()
	}
	// wireguard-go runs every ReceiveFunc in its own goroutine, so the TLS
	// receive routine may block on the stream.
	out = append(out, b.tlsReceive(sess))
	return out, actual, nil
}

func (b *PathBind) signalLocked() {
	if b.cond != nil {
		b.cond.Broadcast()
	}
}

// waitStream blocks until a TLS stream object exists or sess is closed.
// It creates the stream with TLSDial once; if that fails it waits for a
// later Send to create it. No polling.
func (b *PathBind) waitStream(sess *bindSession) (DataStream, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	triedDial := false
	for {
		if sess.closed.Load() {
			return nil, net.ErrClosed
		}
		if b.stream != nil {
			return b.stream, nil
		}
		if b.TLSDial != nil && !triedDial {
			triedDial = true
			s, err := b.TLSDial() // must not block on the network
			if err == nil && s != nil && b.stream == nil {
				b.stream = s
			}
			continue
		}
		if b.cond == nil {
			b.cond = sync.NewCond(&b.mu)
		}
		b.cond.Wait()
	}
}

// tlsReceive returns inbound LWRP DATA frames from the TLS stream as
// WireGuard packets whose endpoint is the relay-tls:// marker, so replies
// go back over the stream. Non-DATA frames are skipped. Stream errors are
// handled inside the stream (it waits for the next connection); this
// routine returns only when the bind or the stream is closed.
func (b *PathBind) tlsReceive(sess *bindSession) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			s, err := b.waitStream(sess)
			if err != nil {
				return 0, err
			}
			typ, payload, err := s.ReadFrame()
			if sess.closed.Load() {
				return 0, net.ErrClosed
			}
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return 0, net.ErrClosed
				}
				// Interrupted for another reason, or the stream reported a
				// transient error: wait for a stream/connection again.
				continue
			}
			if typ != tlsFrameData || len(packets) == 0 {
				continue
			}
			if len(payload) > len(packets[0]) {
				continue // cannot fit the receive buffer; drop
			}
			copy(packets[0], payload)
			sizes[0] = len(payload)
			eps[0] = b.markerEndpoint()
			return 1, nil
		}
	}
}

func (b *PathBind) markerEndpoint() conn.Endpoint {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tlsEP == nil {
		b.tlsEP = &tlsEndpoint{raw: defaultTLSMarker}
	}
	return b.tlsEP
}

func (b *PathBind) wrapReceive(inner conn.ReceiveFunc) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, err := inner(packets, sizes, eps)
			if err != nil {
				return n, err
			}
			if n == 0 {
				return 0, nil
			}
			if b.Tap == nil {
				return n, nil
			}
			// BatchSize is 1 for UDPBind and guardedBind; still scan the batch.
			kept := 0
			for i := 0; i < n; i++ {
				from := endpointAddrPort(eps[i])
				if b.Tap(packets[i][:sizes[i]], from) {
					continue
				}
				if kept != i {
					// ReceiveFuncs own the buffer slots; move metadata only.
					sizes[kept] = sizes[i]
					eps[kept] = eps[i]
					copy(packets[kept][:sizes[i]], packets[i][:sizes[i]])
				}
				kept++
			}
			if kept > 0 {
				return kept, nil
			}
			// Everything in this batch was consumed; read again.
		}
	}
}

func endpointAddrPort(ep conn.Endpoint) netip.AddrPort {
	if ep == nil {
		return netip.AddrPort{}
	}
	switch e := ep.(type) {
	case *udpEndpoint:
		return e.ap
	case *conn.StdNetEndpoint:
		return e.AddrPort
	default:
		ap, err := netip.ParseAddrPort(ep.DstToString())
		if err != nil {
			return netip.AddrPort{}
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
}

// Close closes the inner bind and unblocks the TLS receive routine. A TLS
// stream that supports Interrupt (relay.Client) is interrupted, not closed,
// so it can be reused after the next Open; any other stream is closed.
func (b *PathBind) Close() error {
	b.mu.Lock()
	if b.sess != nil {
		b.sess.closed.Store(true)
	}
	s := b.stream
	b.signalLocked()
	b.mu.Unlock()
	if s != nil {
		if i, ok := s.(interface{ Interrupt() }); ok {
			i.Interrupt()
		} else if c, ok := s.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	}
	if b.Inner == nil {
		return nil
	}
	return b.Inner.Close()
}

func (b *PathBind) SetMark(mark uint32) error {
	if b.Inner == nil {
		return nil
	}
	return b.Inner.SetMark(mark)
}

func (b *PathBind) BatchSize() int {
	if b.Inner == nil {
		return 1
	}
	return b.Inner.BatchSize()
}

// Send delivers packets to a relay-tls:// endpoint via DATA frames, or
// delegates every other endpoint to Inner.Send unchanged.
func (b *PathBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if _, ok := ep.(*tlsEndpoint); ok {
		return b.sendTLS(bufs)
	}
	if b.Inner == nil {
		return net.ErrClosed
	}
	return b.Inner.Send(bufs, ep)
}

func (b *PathBind) sendTLS(bufs [][]byte) error {
	b.mu.Lock()
	if b.stream == nil {
		if b.TLSDial == nil {
			b.mu.Unlock()
			return errors.New("wgnet: PathBind has no TLSDial for relay-tls://")
		}
		s, err := b.TLSDial()
		if err != nil {
			b.mu.Unlock()
			return err
		}
		b.stream = s
	}
	s, rekey := b.stream, b.rekey
	b.signalLocked()
	b.mu.Unlock()
	// Network I/O without b.mu so the TLS receive routine is not blocked.
	// A failed send leaves the stream in place: the stream itself drops the
	// broken connection and applies its reconnect backoff.
	tracked, ok := s.(interface {
		SendDATAWithReconnect([]byte) (func() bool, error)
	})
	for _, buf := range bufs {
		if !ok || rekey == nil {
			if err := s.SendDATA(buf); err != nil {
				return err
			}
			continue
		}
		current, err := tracked.SendDATAWithReconnect(buf)
		if err != nil {
			return err
		}
		// A handshake already underway must not restart itself. A transport
		// packet (including a keepalive) uses the previous WireGuard session.
		if current != nil && len(buf) >= wgMinTransportSize && buf[0] == wgTransportData {
			rekey(current)
		}
	}
	return nil
}

// ParseEndpoint returns a marker endpoint for relay-tls:// strings; every
// other string is parsed by the inner bind.
func (b *PathBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if strings.HasPrefix(s, relayTLSPrefix) {
		rest := strings.TrimPrefix(s, relayTLSPrefix)
		if rest == "" {
			return nil, errors.New("wgnet: empty relay-tls:// endpoint")
		}
		ep := &tlsEndpoint{raw: s}
		b.mu.Lock()
		b.tlsEP = ep
		b.mu.Unlock()
		return ep, nil
	}
	if b.Inner == nil {
		return nil, errors.New("wgnet: PathBind.Inner is nil")
	}
	return b.Inner.ParseEndpoint(s)
}

package lwmobile

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
)

// Filtered mode includes our UID in the VPN. On every Open, including a
// reopen, protect each UDP socket before it is bound. These wildcard sockets
// follow the system's physical route; they do not retain an old Network.
type guardedBind struct {
	guard  SocketGuard
	mu     sync.Mutex
	v4, v6 *net.UDPConn
}

func (b *guardedBind) listen(network, host string, port uint16) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: protectControl(b.guard)}
	s, err := lc.ListenPacket(context.Background(), network, net.JoinHostPort(host, strconv.Itoa(int(port))))
	if errors.Is(err, syscall.EAFNOSUPPORT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.(*net.UDPConn), nil
}

func (b *guardedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	return b.open(port, b.listen)
}

func (b *guardedBind) open(port uint16, listen func(string, string, uint16) (*net.UDPConn, error)) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.v4 != nil || b.v6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	for attempt := 0; ; attempt++ {
		v4, err := listen("udp4", "0.0.0.0", port)
		if err != nil {
			return nil, 0, err
		}
		chosen := port
		if v4 != nil {
			chosen = v4.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		}
		v6, err := listen("udp6", "::", chosen)
		if err != nil {
			if v4 != nil {
				v4.Close()
			}
			if v4 != nil && port == 0 && attempt < 8 && errors.Is(err, syscall.EADDRINUSE) {
				continue
			}
			return nil, 0, err
		}
		var fns []conn.ReceiveFunc
		if v4 != nil {
			fns = append(fns, receiveUDP(v4))
		}
		if v6 != nil {
			fns = append(fns, receiveUDP(v6))
			chosen = v6.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		}
		if len(fns) == 0 {
			return nil, 0, syscall.EAFNOSUPPORT
		}
		b.v4, b.v6 = v4, v6
		return fns, chosen, nil
	}
}

func receiveUDP(socket *net.UDPConn) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, src, err := socket.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: netip.AddrPortFrom(src.Addr().Unmap(), src.Port())}
		return 1, nil
	}
}
func (b *guardedBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var err error
	if b.v4 != nil {
		err = b.v4.Close()
		b.v4 = nil
	}
	if b.v6 != nil {
		e := b.v6.Close()
		b.v6 = nil
		if err == nil {
			err = e
		}
	}
	return err
}
func (b *guardedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	target, ok := ep.(*conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	socket := b.v6
	if target.Addr().Is4() {
		socket = b.v4
	}
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if _, err := socket.WriteToUDPAddrPort(buf, target.AddrPort); err != nil {
			return err
		}
	}
	return nil
}
func (b *guardedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: a}, nil
}
func (b *guardedBind) BatchSize() int { return 1 }
func (b *guardedBind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("explicit WireGuard marks are unsupported")
	}
	return nil
}

// The tunnel may classify transient ListenPacket errors on this bind using
// the same conservative rules as the unfiltered StdNetBind.
func (b *guardedBind) ProtectedUDPListen() {}

// UDPConns returns the underlying IPv4 and IPv6 sockets (either may be nil
// when the address family is unavailable or the bind is closed).
func (b *guardedBind) UDPConns() (v4, v6 *net.UDPConn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.v4, b.v6
}

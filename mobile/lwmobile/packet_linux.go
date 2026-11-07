//go:build linux

package lwmobile

import (
	"errors"
	"io"
	"net"
	"os"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

func packetDescriptor(fd int) (bool, error) {
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if errors.Is(err, unix.ENOTSOCK) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind != unix.SOCK_DGRAM && kind != unix.SOCK_SEQPACKET {
		return false, errors.New("expected a Unix packet socket")
	}
	peer, err := unix.Getpeername(fd)
	if err != nil {
		return false, err
	}
	if _, ok := peer.(*unix.SockaddrUnix); !ok {
		return false, errors.New("expected a connected Unix socket pair")
	}
	return true, nil
}

// net.FileConn duplicates the fd into a pollable connection; this call owns
// and closes the transferred fd even when duplication/inspection fails.
func openPacketTUN(fd, mtu int) (tun.Device, error) {
	f := os.NewFile(uintptr(fd), "vpn-worker-packet")
	if f == nil {
		return nil, errors.New("invalid packet descriptor")
	}
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, errors.New("expected Unix packet transport")
	}
	events := make(chan tun.Event)
	close(events) // tunnel.Start explicitly brings this fixed transport up.
	return &socketTUN{socket: socket, mtu: mtu, events: events}, nil
}

type socketTUN struct {
	socket *net.UnixConn
	mtu    int
	events <-chan tun.Event
}

func (t *socketTUN) File() *os.File           { return nil }
func (t *socketTUN) Name() (string, error)    { return "lazywolf-packet", nil }
func (t *socketTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *socketTUN) BatchSize() int           { return 1 }
func (t *socketTUN) Events() <-chan tun.Event { return t.events }
func (t *socketTUN) Close() error             { return t.socket.Close() }
func (t *socketTUN) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || off < 0 || off >= len(bufs[0]) {
		return 0, io.ErrShortBuffer
	}
	n, _, flags, _, err := t.socket.ReadMsgUnix(bufs[0][off:], nil)
	if err != nil {
		return 0, err
	}
	if flags&unix.MSG_TRUNC != 0 || n > t.mtu {
		return 0, io.ErrShortBuffer
	}
	if n == 0 {
		return 0, io.EOF
	}
	sizes[0] = n
	return 1, nil
}
func (t *socketTUN) Write(bufs [][]byte, off int) (int, error) {
	for i, b := range bufs {
		if off < 0 || off >= len(b) || len(b)-off > t.mtu {
			return i, io.ErrShortBuffer
		}
		n, err := t.socket.Write(b[off:])
		if err != nil {
			return i, err
		}
		if n != len(b)-off {
			return i, io.ErrShortWrite
		}
	}
	return len(bufs), nil
}

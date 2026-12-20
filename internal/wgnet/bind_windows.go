package wgnet

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

const (
	sioUDPConnReset = 0x9800000C // IOC_IN | IOC_VENDOR | 12
	sioUDPNetReset  = 0x9800000F // IOC_IN | IOC_VENDOR | 15

	wsaeMsgSize   = syscall.Errno(10040)
	wsaeNetReset  = syscall.Errno(10052)
	wsaeConnReset = syscall.Errno(10054)
)

// TuneUDPSocket stops Windows from reporting ICMP "port unreachable" /
// TTL expiry for earlier sends as WSAECONNRESET / WSAENETRESET on later
// reads of the UDP socket. Best effort; TransientUDPError covers misses.
func TuneUDPSocket(c *net.UDPConn) {
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		for _, code := range []uint32{sioUDPConnReset, sioUDPNetReset} {
			off := uint32(0)
			var ret uint32
			_ = syscall.WSAIoctl(syscall.Handle(fd), code, (*byte)(unsafe.Pointer(&off)), 4, nil, 0, &ret, nil, 0)
		}
	})
}

// TransientUDPError reports UDP socket errors that only echo an earlier
// ICMP error or an oversized datagram; the socket stays usable.
func TransientUDPError(err error) bool {
	return errors.Is(err, wsaeConnReset) || errors.Is(err, wsaeNetReset) || errors.Is(err, wsaeMsgSize)
}

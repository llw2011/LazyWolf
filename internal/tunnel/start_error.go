package tunnel

import (
	"errors"
	"net"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
)

// ErrTransientUDPListen marks only the narrowly identified failure to open
// a standard UDP listener during startup. The original error is deliberately
// not retained or exported: it can contain network details or log material.
// The caller still owns the decision whether a network event justifies a
// bounded retry. Start has already closed its TUN when returning this error.
var ErrTransientUDPListen = errors.New("client: temporary network unavailable during UDP startup")

// Device.Up can also fail while closing an old bind or creating a route
// listener. The pinned standard bind uses net.ListenConfig.ListenPacket for
// UDP socket creation, which wraps that operation in net.OpError. Restricting
// both the source of the sockets and the operation keeps other errors terminal.
// Do not wrap conn.Bind: wireguard-go recognizes *StdNetBind by concrete type
// when configuring Linux route monitoring.
func isTransientUDPListenError(bind conn.Bind, err error) bool {
	_, standard := bind.(*conn.StdNetBind)
	_, protected := bind.(interface{ ProtectedUDPListen() })
	if !standard && !protected {
		return false
	}
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "listen" || (op.Net != "udp4" && op.Net != "udp6") {
		return false
	}
	// EADDRNOTAVAIL is included because a bind can race the interface losing
	// its address during a network handover; a later network event may succeed.
	return errors.Is(op.Err, syscall.ENETDOWN) || errors.Is(op.Err, syscall.ENETUNREACH) ||
		errors.Is(op.Err, syscall.EHOSTUNREACH) || errors.Is(op.Err, syscall.EADDRNOTAVAIL)
}

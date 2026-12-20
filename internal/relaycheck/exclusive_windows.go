//go:build windows

package relaycheck

import "syscall"

// ExclusiveSocket is the ListenConfig control hook for the worker and both
// temporary sockets. WinSock defines SO_EXCLUSIVEADDRUSE as ~SO_REUSEADDR.
// Apply it before bind so another local socket cannot take over a test port.
func ExclusiveSocket(_, _ string, raw syscall.RawConn) error {
	var failed error
	if err := raw.Control(func(fd uintptr) {
		failed = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, ^syscall.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return failed
}

//go:build !windows

package relaycheck

import "syscall"

// ExclusiveSocket needs no extra options without SO_REUSEPORT.
func ExclusiveSocket(_, _ string, _ syscall.RawConn) error { return nil }

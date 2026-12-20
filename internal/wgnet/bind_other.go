//go:build !windows

package wgnet

import (
	"errors"
	"net"
	"syscall"
)

func TuneUDPSocket(*net.UDPConn) {}

func TransientUDPError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EMSGSIZE)
}

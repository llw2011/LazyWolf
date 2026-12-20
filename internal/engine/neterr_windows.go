package engine

import (
	"errors"
	"syscall"
)

const wsaeConnRefused = syscall.Errno(10061)

// connRefused reports a TCP connect refused by the target (RST).
func connRefused(err error) bool {
	return errors.Is(err, wsaeConnRefused) || errors.Is(err, syscall.ECONNREFUSED)
}

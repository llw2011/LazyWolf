//go:build !windows

package engine

import (
	"errors"
	"syscall"
)

func connRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }

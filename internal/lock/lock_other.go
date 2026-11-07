//go:build !windows && !unix

package lock

import "errors"

var errUnsupported = errors.New("single-instance lock is not supported on this platform")

func acquire(string) (handle, error) { return nil, errUnsupported }

func held(string) (bool, error) { return false, errUnsupported }

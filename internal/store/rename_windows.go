//go:build windows

package store

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// rename replaces newpath with oldpath. On Windows a virus scanner, indexer
// or backup tool may briefly hold the target open, making MoveFileEx fail
// with ERROR_SHARING_VIOLATION or ERROR_ACCESS_DENIED. Only those two
// errors are retried, a fixed small number of times about 50ms apart.
// This is a bounded retry after a failure, not polling: it never runs
// unless a rename has just failed, and it gives up after the last attempt.
func rename(oldpath, newpath string) error {
	const attempts = 5
	var err error
	for i := 0; i < attempts; i++ {
		if err = os.Rename(oldpath, newpath); err == nil || !retryable(err) {
			return err
		}
		if i < attempts-1 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	return err
}

func retryable(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == 32 || errno == 5) // ERROR_SHARING_VIOLATION, ERROR_ACCESS_DENIED
}

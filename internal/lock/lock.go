// Package lock provides the single-instance lock: an exclusively opened
// <data>/lazywolf.lock held for the whole lifetime of `lazywolf run`.
// The operating system drops it when the process exits, even on a crash,
// so a stale lock file never blocks the next start.
package lock

import (
	"errors"
	"path/filepath"
)

// FileName is the lock file inside the data directory.
const FileName = "lazywolf.lock"

// ErrHeld means another process holds the lock.
var ErrHeld = errors.New("lock is held by another process")

// Path returns the lock file path for a data directory.
func Path(dataDir string) string { return filepath.Join(dataDir, FileName) }

// Lock is a held single-instance lock.
type Lock struct {
	path string
	h    handle
}

// Acquire takes the lock at path, creating the file if needed. It fails
// with an error wrapping ErrHeld if another holder exists. It never waits.
func Acquire(path string) (*Lock, error) {
	h, err := acquire(path)
	if err != nil {
		return nil, err
	}
	return &Lock{path: path, h: h}, nil
}

// Path returns the lock file path.
func (l *Lock) Path() string { return l.path }

// Release drops the lock. It is safe to call more than once.
func (l *Lock) Release() error {
	if l == nil || l.h == nil {
		return nil
	}
	err := l.h.release()
	l.h = nil
	return err
}

// Held reports whether some process currently holds the lock at path,
// without taking it (used by doctor). A missing file means not held.
func Held(path string) (bool, error) { return held(path) }

type handle interface{ release() error }

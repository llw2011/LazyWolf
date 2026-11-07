//go:build !windows

package store

import "os"

// rename is os.Rename; POSIX rename does not fail on open targets.
func rename(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }

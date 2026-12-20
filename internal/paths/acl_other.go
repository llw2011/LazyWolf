//go:build !windows

package paths

import (
	"fmt"
	"os"
)

// Restrict on non-Windows systems just keeps a directory owner-only
// (0700), or a file (0600).
func Restrict(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return os.Chmod(path, 0o600)
	}
	return os.Chmod(path, 0o700)
}

// CheckRestricted reports whether dir is owner-only (no group/other bits).
func CheckRestricted(dir string) (bool, string, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return false, "", err
	}
	perm := fi.Mode().Perm()
	if perm&0o077 != 0 {
		return false, fmt.Sprintf("mode %04o allows group/other access", perm), nil
	}
	return true, fmt.Sprintf("mode %04o (owner only)", perm), nil
}

// CheckFileAccess reports whether a data file is owner-only.
func CheckFileAccess(path string) (bool, error) {
	ok, _, err := CheckRestricted(path)
	return ok, err
}

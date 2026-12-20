//go:build !windows

package audit

import (
	"errors"
	"os"
	"syscall"
)

func rejectReparse(string) error { return nil }
func rejectUntrustedOwner(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return errors.New("audit path has an untrusted owner")
	}
	return nil
}
func rejectHardlinks(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return errors.New("audit file has multiple hard links or unknown link count")
	}
	return nil
}

//go:build !windows

package relaypair

import (
	"os"
	"syscall"
)

func checkEntry(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if info.IsDir() {
		return true, nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || stat.Nlink != 1 {
		return false, ErrRejected
	}
	return false, nil
}

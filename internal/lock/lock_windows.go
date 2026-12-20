//go:build windows

package lock

import (
	"errors"
	"fmt"
	"syscall"
)

const errSharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION

type winHandle syscall.Handle

func (h winHandle) release() error { return syscall.CloseHandle(syscall.Handle(h)) }

// acquire opens the file with share mode 0: while the handle is open no
// other process (or handle) can open it at all.
func acquire(path string) (handle, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if errors.Is(err, errSharingViolation) {
			return nil, fmt.Errorf("%s: %w", path, ErrHeld)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return winHandle(h), nil
}

// held probes with a fully shared read open, which fails with a sharing
// violation while the exclusive handle exists. The probe handle is closed
// immediately.
func held(path string) (bool, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	switch {
	case err == nil:
		syscall.CloseHandle(h)
		return false, nil
	case errors.Is(err, errSharingViolation):
		return true, nil
	case errors.Is(err, syscall.ERROR_FILE_NOT_FOUND), errors.Is(err, syscall.ERROR_PATH_NOT_FOUND):
		return false, nil
	default:
		return false, err
	}
}

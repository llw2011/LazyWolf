//go:build windows

// Package winlocal protects file operations shared by Windows update and
// host setup. A local path is not a substitute for verifying the contents.
package winlocal

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

var ErrUnsafe = errors.New("unsafe local path")

func Valid(path string) bool {
	if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 || filepath.Clean(path) != path || strings.Contains(path[2:], ":") {
		return false
	}
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return false
	}
	for dir := filepath.Dir(path); len(dir) > 3; dir = filepath.Dir(dir) {
		p, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return false
		}
		a, err := windows.GetFileAttributes(p)
		if err != nil || a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || a&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return false
		}
	}
	return true
}

// OpenLocked holds a file without write or delete sharing and rejects hard links.
func OpenLocked(path string) (*os.File, error) { return pin(path, false) }

// PinDirectory prevents renaming the directory while using its verified child.
func PinDirectory(dir string) (*os.File, error) { return pin(dir, true) }

func pin(path string, dir bool) (*os.File, error) {
	if !Valid(path) {
		return nil, ErrUnsafe
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access, share := uint32(windows.GENERIC_READ), uint32(windows.FILE_SHARE_READ)
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION)
	if dir {
		access = windows.FILE_READ_ATTRIBUTES
		share |= windows.FILE_SHARE_WRITE
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n >= uint32(len(buf)) || !strings.EqualFold(windows.UTF16ToString(buf[:n]), "\\\\?\\"+path) ||
		windows.GetFileInformationByHandle(h, &info) != nil || !dir && info.NumberOfLinks != 1 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		windows.CloseHandle(h)
		return nil, ErrUnsafe
	}
	return os.NewFile(uintptr(h), path), nil
}

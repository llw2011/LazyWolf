package clientserviceid

import (
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Managed stays true when the service is stopped or reconnecting. Only
// an activated installation owns the profile, never a staged snapshot.
func Managed(data, name string) bool {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	return err == nil && managedAt(filepath.Join(base, "LazyWolfClient"), data, name)
}

func regular(path string, directory bool) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attr, err := windows.GetFileAttributes(p)
	return err == nil && attr&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 &&
		(attr&windows.FILE_ATTRIBUTE_DIRECTORY != 0) == directory
}

func managedAt(root, data, name string) bool {
	file := filepath.Join(root, "profile.id")
	if !regular(root, true) || !regular(filepath.Join(root, "enabled"), false) || !regular(file, false) {
		return false
	}
	f, err := os.Open(file)
	if err != nil {
		return false
	}
	defer f.Close()
	id := ID(data, name)
	b, err := io.ReadAll(io.LimitReader(f, int64(len(id)+1)))
	return err == nil && string(b) == id
}

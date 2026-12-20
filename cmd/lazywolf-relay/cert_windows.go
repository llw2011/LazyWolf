package main

import (
	"crypto/tls"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"lazywolf/internal/relaypair"
	"lazywolf/internal/tlscert"
)

func identityFile(name string) bool { return name == tlscert.KeyFile || name == tlscert.CertFile }

// NewRegistry already checked the directory DACL and all ancestors.
func privateDir(fi os.FileInfo) bool { return fi.IsDir() }

func privateFile(path string, fi os.FileInfo) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(h, &info) == nil && info.NumberOfLinks == 1 &&
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) == 0
}

func (s *relayStore) certificate(address string) (tls.Certificate, error) {
	// The console can recover by rotating a damaged key. An existing
	// relay must instead stop and retain the original pinned identity.
	if !s.fresh {
		info := tlscert.Inspect(s.root.Name())
		if !info.Present || info.Err != nil || info.KeyErr != nil {
			return tls.Certificate{}, relaypair.ErrRejected
		}
	}
	cert, err := tlscert.Ensure(s.root.Name(), []string{address}, time.Now())
	return cert.Cert, err
}

//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// The signed website installer supplies this origin only on a button press.
// Never turn an arbitrary environment variable into a network destination.
// Generic installers supply an empty string. No download history is read.
const setupOriginSHA256 = "771ace7f64fc0e2ecb45beedecafdc3974e7f0e8ef4782839cdf9d44f1efed1e"

func setupOfficialIPURL(origin, digest string) string {
	if origin == "" || len(origin) > 300 {
		return ""
	}
	sum := sha256.Sum256([]byte(origin))
	if hex.EncodeToString(sum[:]) != digest {
		return ""
	}
	return origin + "/lazywolf/home/ip"
}

// 3322 asks clients to wait at least one minute between requests. The
// preflight process exits after each click, so use a zero-byte time marker
// shared by the two setup pages. No IP, URL or identifier is stored.
// Skip this provider on a lock conflict or an unsafe/unwritable marker.
func reserveSetup3322() bool {
	path := filepath.Join(os.TempDir(), "LazyWolf-3322.cooldown")
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	open := func(mode uint32) (windows.Handle, error) {
		return windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES, 0,
			nil, mode, windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	}
	h, err := open(windows.CREATE_NEW)
	existing := err == windows.ERROR_FILE_EXISTS
	if existing {
		h, err = open(windows.OPEN_EXISTING)
	}
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		info.FileSizeHigh != 0 || info.FileSizeLow != 0 {
		return false
	}
	if existing && time.Since(time.Unix(0, info.LastWriteTime.Nanoseconds())) < time.Minute {
		return false
	}
	now := windows.NsecToFiletime(time.Now().UnixNano())
	return windows.SetFileTime(h, nil, nil, &now) == nil
}

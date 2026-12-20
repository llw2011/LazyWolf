//go:build windows

package clientsvc

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"lazywolf/internal/winelevate"
)

// UpdatePair checks the sole extra name allowed during an interrupted
// replacement. It confers no trust: the privileged caller must separately
// validate the installation ACLs and the protected pending transaction.
func UpdatePair(image, hash string) bool {
	if !opaqueHex(hash, 64) || !plainPath(image, false) {
		return false
	}
	alias := image + ".ota.previous." + hash
	if !plainPath(alias, false) {
		return false
	}
	a, err := os.Open(image)
	if err != nil {
		return false
	}
	defer a.Close()
	b, err := os.Open(alias)
	if err != nil {
		return false
	}
	defer b.Close()
	var first, second windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(a.Fd()), &first) != nil ||
		windows.GetFileInformationByHandle(windows.Handle(b.Fd()), &second) != nil ||
		first.NumberOfLinks != 2 || second.NumberOfLinks != 2 ||
		first.VolumeSerialNumber != second.VolumeSerialNumber ||
		first.FileIndexHigh != second.FileIndexHigh || first.FileIndexLow != second.FileIndexLow {
		return false
	}
	digest, err := imageDigest(image)
	return err == nil && hex.EncodeToString(digest) == hash
}

// This exception is solely for entering the updater after a power loss.
// Normal service startup, tray actions and installation validation continue
// to require a single link. Nothing from a user-writable location is trusted.
func InterruptedUpdateImage(exe string) bool {
	p, err := location()
	if err != nil || !strings.EqualFold(exe, p.exe) || checkImageParent(p.base, p.exe) != nil ||
		checkObjectLinks(p.exe, false, false, 2) != nil {
		return false
	}
	path := p.exe + ".ota.json"
	if checkInstalledObject(path, false, false) != nil {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var r struct {
		Pending bool
		OldHash string
		Current struct{ Manifest struct{ SHA256 string } }
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(raw) > 8192 || json.Unmarshal(raw, &r) != nil || !r.Pending {
		return false
	}
	return UpdatePair(p.exe, r.OldHash) || UpdatePair(p.exe, r.Current.Manifest.SHA256)
}

// UpdateImage identifies the installed client, never a path supplied by a
// download, a caller or an untrusted SCM registration.
func UpdateImage() (string, error) {
	p, err := location()
	if err != nil {
		return "", err
	}
	if err := secureInstalledImage(p.base, p.exe); err != nil && !InterruptedUpdateImage(p.exe) {
		return "", err
	}
	ok, err := Installed(p.exe)
	if err != nil || ok != p.enabled() {
		return "", errors.New("incomplete client installation")
	}
	return p.exe, nil
}

// UpdateProfile checks the installed identity even if the new process has
// not managed to publish valid status. No connection credential is read.
func UpdateProfile() (string, error) {
	p, err := location()
	if err != nil {
		return "", err
	}
	return p.activeProfileID()
}

// NewUpdateFile applies exactly the same ACL as the installer. All callers
// must be the installed executable, elevated with the user's consent.
func NewUpdateFile() (*os.File, error) {
	p, err := installedLocation()
	if err != nil || !windows.GetCurrentProcessToken().IsElevated() {
		return nil, windows.ERROR_ACCESS_DENIED
	}
	return createProtectedImage(filepath.Join(p.base, "update-"+rand.Text()+".exe"))
}

// A persistent transaction may be the only record left after an interrupted
// update. Never trust a writable record or backup on the elevated path.
func ProtectedUpdateFile(path string) bool {
	p, err := location()
	if err != nil || (secureInstalledImage(p.base, p.exe) != nil && !InterruptedUpdateImage(p.exe)) {
		return false
	}
	hash, backup := strings.CutPrefix(path, p.exe+".ota.previous.")
	if path != p.exe+".ota.json" && (!backup || !opaqueHex(hash, 64)) {
		return false
	}
	return checkInstalledObject(path, false, false) == nil
}

// ElevateUpdate only accepts an opaque, signed release descriptor. The
// elevated handler revalidates the user, its own location and the payload.
func ElevateUpdate(hwnd uintptr, request string, started func()) (uint32, error) {
	exe, err := UpdateImage()
	u, userErr := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || userErr != nil {
		return 0, errors.New("无法确认开机连接，请重新打开懒狼")
	}
	return winelevate.Run(hwnd, exe, windows.ComposeCommandLine([]string{"-client-update", u.User.Sid.String(), request}), started)
}

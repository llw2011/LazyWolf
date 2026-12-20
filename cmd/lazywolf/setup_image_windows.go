//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"lazywolf/internal/wininstall"
)

// Installer only. A verified copy of the same release fixes its installed
// twin, never a user-specified path or an image belonging to another service.
func sealSetupImage(args []string) int {
	if len(args) != 2 || args[0] != "-sha256" || len(args[1]) != sha256.Size*2 {
		return 2
	}
	var digest [sha256.Size]byte
	if _, err := hex.Decode(digest[:], []byte(args[1])); err != nil {
		return 2
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return 3
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || !token.IsElevated() {
		return 3
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return 4
	}
	exe := filepath.Join(base, "LazyWolf", "lazywolf.exe")
	self, err := os.Executable()
	if err != nil || strings.EqualFold(exe, self) || !serviceImageIsLocal(self) || !serviceImageIsLocal(exe) {
		return 4
	}
	f, err := os.Open(self)
	if err != nil {
		return 5
	}
	defer f.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, f); err != nil || !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), args[1]) {
		return 5
	}
	svc, openErr := openServerService(defaultServiceName, 0)
	if openErr == nil {
		defer svc.Close()
	}
	code, err := serverCheckResult(svc, openErr, defaultServiceName, exe)
	if err != nil || (code != serviceAbsent && code != serviceStopped) {
		return 6
	}
	if err := wininstall.SealHostImage(digest, user.User.Sid); err != nil {
		return 7
	}
	return 0
}

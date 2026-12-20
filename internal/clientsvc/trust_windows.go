//go:build windows

package clientsvc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"lazywolf/internal/wininstall"
)

const (
	// Both the tray (Users) and the virtual account (Service) need RX.
	// Set the owner at creation: a user's implicit WRITE_DAC as owner
	// would defeat an otherwise read-only grant.
	installDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)(A;OICI;GRGX;;;SU)"
)

func checkInstalledObject(path string, dir, anchor bool) error {
	return checkObjectLinks(path, dir, anchor, 1)
}

func checkObjectLinks(path string, dir, anchor bool, links uint32) error {
	return wininstall.CheckObjectLinks(path, dir, anchor, links)
}

func checkInstallAnchor(base string) error {
	p, err := location()
	if err != nil {
		return err
	}
	if !strings.EqualFold(p.base, base) {
		return errors.New("unexpected installation directory")
	}
	return checkInstalledObject(filepath.Dir(base), true, true)
}

// secureInstallDir never repairs a pre-existing directory in place. An
// existing unsecured tree may already contain files from another account.
func secureInstallDir(base string) error {
	if err := checkInstallAnchor(base); err != nil {
		return err
	}
	if err := restrictedDir(base, installDirSDDL); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	return checkInstalledObject(base, true, false)
}

func checkImageParent(base, exe string) error {
	if !strings.EqualFold(exe, filepath.Join(base, imageName)) {
		return errors.New("unexpected installed image name")
	}
	if err := checkInstallAnchor(base); err != nil {
		return err
	}
	return checkInstalledObject(base, true, false)
}

func secureInstalledImage(base, exe string) error {
	if err := checkImageParent(base, exe); err != nil {
		return err
	}
	return checkInstalledObject(exe, false, false)
}

// IsInstalledImage verifies the program owning a tray window before a
// foreground application offers it permission to display a menu.
func IsInstalledImage(path string) bool {
	p, err := location()
	return err == nil && strings.EqualFold(path, p.exe) && secureInstalledImage(p.base, p.exe) == nil
}

func createInstalledImage(exe string) (*os.File, error) {
	if err := checkImageParent(filepath.Dir(exe), exe); err != nil {
		return nil, err
	}
	return createProtectedImage(exe)
}

func createProtectedImage(exe string) (*os.File, error) {
	sd, err := windows.SecurityDescriptorFromString(strings.ReplaceAll(installDirSDDL, "OICI", ""))
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	ptr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), exe), nil
}

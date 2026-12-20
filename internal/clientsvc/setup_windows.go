//go:build windows

package clientsvc

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"lazywolf/internal/client"
	"lazywolf/internal/lock"
)

const autorun = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
const trayValue = "LazyWolfTray"

func (p locations) trayAtLogin(enable bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, autorun, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	command := syscall.EscapeArg(p.exe) + " -tray"
	v, _, err := k.GetStringValue(trayValue)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	if err == nil && !strings.EqualFold(v, command) {
		return errors.New("existing tray command belongs to another installation")
	}
	if enable {
		return k.SetStringValue(trayValue, command)
	}
	if err == nil {
		return k.DeleteValue(trayValue)
	}
	return nil
}

func imageDigest(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func (p locations) copyImage(source string) (bool, error) {
	if !plainPath(source, false) {
		return false, errors.New("invalid image")
	}
	want, err := imageDigest(source)
	if err != nil {
		return false, err
	}
	if err := secureInstallDir(p.base); err != nil {
		return false, err
	}
	if !plainPath(p.base, true) {
		return false, errors.New("invalid install directory")
	}
	if _, err := os.Lstat(p.exe); err == nil {
		// A previously removed service can be enabled again from the same build.
		if err := secureInstalledImage(p.base, p.exe); err != nil {
			return false, err
		}
		hash, err := imageDigest(p.exe)
		if err != nil || !bytes.Equal(hash, want) {
			return false, errors.New("another desktop image is installed")
		}
		return false, nil
	}
	in, err := os.Open(source)
	if err != nil {
		return false, err
	}
	defer in.Close()
	out, err := createInstalledImage(p.exe)
	if err != nil {
		return false, err
	}
	_, copyErr := io.Copy(out, in)
	err = errors.Join(copyErr, out.Sync(), out.Close())
	hash, checkErr := imageDigest(p.exe)
	if err != nil || checkErr != nil || !bytes.Equal(hash, want) {
		_ = os.Remove(p.exe)
		return false, errors.New("cannot verify installed client")
	}
	return true, nil
}

// Prepare and enable are separate so a running legacy client remains untouched
// until the actual SCM account has decrypted and checked the profile offline.
func Setup(action, data, name string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return windows.ERROR_ELEVATION_REQUIRED
	}
	if !filepath.IsAbs(data) || client.ValidName(name) != nil {
		return errors.New("invalid client selection")
	}
	p, err := location()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if !strings.EqualFold(p.exe, exe) {
		created := false
		if action == "install" || action == "prepare" {
			created, err = p.copyImage(exe)
			if err != nil {
				return err
			}
		}
		if secureInstalledImage(p.base, p.exe) != nil {
			return errors.New("missing installed client")
		}
		u, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return err
		}
		cmd := exec.Command(p.exe, "-client-setup", action, "-data", data, "-name", name, "-owner", u.User.Sid.String())
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		cmd.Stderr = os.Stderr
		err = cmd.Run()
		if err != nil && created {
			if installed, e := Installed(p.exe); e == nil && !installed {
				_ = os.Remove(p.exe)
				_ = os.Remove(p.base)
			}
		}
		var failure *exec.ExitError
		if errors.As(err, &failure) && failure.ExitCode() > 0 {
			return windows.Errno(failure.ExitCode())
		}
		return err
	}
	if _, err := installedLocation(); err != nil {
		return err
	}
	// The installer and the signed update worker share one crash-safe lock.
	l, err := lock.Acquire(p.exe + ".ota.lock")
	if err != nil {
		return err
	}
	defer l.Release()
	switch action {
	case "prepare":
		return prepare(data, name)
	case "install":
		if err := prepare(data, name); err != nil {
			return err
		}
		if err := enable(p, data, name); err != nil {
			return errors.Join(err, remove(p, data, name))
		}
		return nil
	case "enable":
		return enable(p, data, name)
	case "remove":
		return remove(p, data, name)
	default:
		return errors.New("unknown setup action")
	}
}

func enable(p locations, data, name string) error {
	if !p.matches(data, name) || p.enabled() {
		return errors.New("no staged profile")
	}
	if err := p.trayAtLogin(true); err != nil {
		return err
	}
	if err := activate(data, name); err != nil {
		_ = p.trayAtLogin(false)
		return fmt.Errorf("activation failed: %w", err)
	}
	return nil
}

func remove(p locations, data, name string) error {
	if !p.matches(data, name) {
		return errors.New("not the selected profile")
	}
	if err := Stop(); err != nil {
		return err
	}
	if err := Unregister(p.exe); err != nil {
		return err
	}
	return errors.Join(p.trayAtLogin(false), p.erase())
}

// Tray runs the installed GUI image, never a console shell. Its process
// remains independent of the desktop window and is not the tunnel owner.
func Tray(show bool) error {
	p, err := location()
	if err != nil {
		return err
	}
	if !p.enabled() || secureInstalledImage(p.base, p.exe) != nil {
		return errors.New("missing service")
	}
	arg := "-tray"
	if show {
		arg = "-tray-menu"
	}
	cmd := exec.Command(p.exe, arg)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

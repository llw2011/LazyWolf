//go:build windows

package otawindows

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
	"lazywolf/internal/clientsvc"
)

// Only invoked on the existing local image or on the *verified* staged
// executable. The elevated process never executes the user cache file.
func probe(path, want string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-version")
	cmd.Dir = filepath.Dir(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != "LazyWolf Desktop "+want {
		return errInvalid
	}
	return nil
}

func captureService(r *record) error {
	exe, err := clientsvc.UpdateImage()
	if err != nil {
		return errInvalid
	}
	installed, err := clientsvc.Installed(exe)
	if err != nil {
		return err
	}
	if !installed {
		return nil
	}
	st, err := clientsvc.Query()
	if err != nil {
		return errInvalid
	}
	v, err := clientsvc.CurrentDesktop()
	if err != nil || v.Profile == "" {
		return errInvalid
	}
	r.Profile = v.Profile
	if st == svc.Stopped {
		return nil
	}
	if st != svc.Running || v.Version != r.OldVersion || v.PID == 0 {
		return errInvalid
	}
	r.Running, r.Connected = true, v.Phase == "已连接"
	return nil
}

func healthy(v clientsvc.DesktopView, want string, r record) bool {
	if v.PID == 0 || v.Version != want || v.NeedsUpdate || r.Profile == "" || v.Profile != r.Profile {
		return false
	}
	switch v.Phase {
	case "已连接":
		return true
	case "等待网络", "正在重新连接":
		return !r.Connected
	}
	return false
}

func sameInstallation(r record) bool {
	exe, err := clientsvc.UpdateImage()
	if err != nil {
		return false
	}
	if r.Profile == "" {
		ok, err := clientsvc.Installed(exe)
		return err == nil && !ok
	}
	id, err := clientsvc.UpdateProfile()
	return err == nil && id == r.Profile
}

func stopService(r record) error {
	if !sameInstallation(r) {
		return errInvalid
	}
	if r.Profile == "" {
		return nil
	}
	return clientsvc.Stop()
}

func resumeService(r record, want string) error {
	if !sameInstallation(r) {
		return errInvalid
	}
	if r.Profile == "" {
		return nil
	}
	if !r.Running {
		st, err := clientsvc.Query()
		if err != nil || st != svc.Stopped {
			return errInvalid
		}
		return nil
	}
	events := make(chan struct{}, 1)
	closeWatch, err := clientsvc.WatchStatus(func() {
		select {
		case events <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return err
	}
	defer closeWatch()
	if err := clientsvc.Start(); err != nil {
		return err
	}
	timer := time.NewTimer(45 * time.Second)
	defer timer.Stop()
	for {
		v, err := clientsvc.CurrentDesktop()
		if err == nil && healthy(v, want, r) {
			return nil
		}
		if state, err := clientsvc.Query(); err != nil || state == svc.Stopped {
			return errInvalid
		}
		select {
		case <-timer.C:
			return context.DeadlineExceeded
		case <-events:
		}
	}
}

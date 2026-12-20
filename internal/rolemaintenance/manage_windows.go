//go:build windows

package rolemaintenance

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/windows"
	"lazywolf/internal/wininstall"
	"lazywolf/internal/winlocal"
)

var errRelayManager = errors.New("无法核对独立中继的安装，请刷新本机组件后重试。")

// The display probe may recognize manual copies. Only an installer-owned
// service with a matching registry hash and verified ACLs has a local panel.
func CanManageRelay(v Overview) bool {
	i := v.RelayInstall
	if !relayManagerInstall(i) || v.Relay.ForegroundPID != 0 {
		return false
	}
	return i.Running && v.Relay.State == Running || !i.Running && v.Relay.State == Stopped
}

func relayManagerInstall(i Info) bool {
	return i.Role == Relay && i.CanRemove() && i.Running == (i.pid != 0)
}

// OpenRelayManager is only for a direct user click. Pin the fixed destination
// before repeating Inspect so the hash covers the very image we launch.
// No service action, command line from SCM or path from the UI is accepted.
func OpenRelayManager(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	base := programFiles()
	if base == "" {
		return errRelayManager
	}
	// Match the installPath checks performed by the relay panel itself.
	for p := base; filepath.Dir(p) != p; p = filepath.Dir(p) {
		if wininstall.CheckObjectLinks(p, true, true, 1) != nil {
			return errRelayManager
		}
	}
	spec := Relay.spec()
	dir := filepath.Join(base, spec.service)
	guard, err := winlocal.PinDirectory(dir)
	if err != nil {
		return errRelayManager
	}
	defer guard.Close()
	exe := filepath.Join(dir, spec.program)
	image, err := winlocal.OpenLocked(exe)
	if err != nil {
		return errRelayManager
	}
	defer image.Close()
	if !relayManagerInstall(Inspect(ctx, Relay)) || !isRoleImage(exe, Relay) {
		return errRelayManager
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		cmd := exec.Command(exe, "manage")
		cmd.Dir = dir
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		if cmd.Start() == nil {
			return cmd.Process.Release()
		}
	} else {
		// Use the panel's own documented elevation entry directly so a
		// canceled Windows prompt is reported back to the desktop.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil || err == syscall.Errno(1) {
			defer windows.CoUninitialize()
		}
		p := windows.StringToUTF16Ptr
		err := windows.ShellExecute(0, p("runas"), p(exe), p("manage -elevated"), p(dir), windows.SW_NORMAL)
		if err == nil {
			return nil
		}
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return context.Canceled
		}
	}
	return errors.New("无法打开独立中继管理，请确认有管理员权限。")
}

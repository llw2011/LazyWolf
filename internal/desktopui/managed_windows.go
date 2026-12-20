package desktopui

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/client"
	"lazywolf/internal/clientserviceid"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
)

func (a *application) stopWatch() {
	if a.startup.stop != nil {
		a.startup.stop()
		a.startup.stop = nil
	}
}

// Installation with a custom data directory may leave no matching local
// profile. Display the verified session without guessing a path or copying keys.
func (a *application) attachBackground(id string) {
	a.startup.attached, a.startup.name, a.startup.lookup = id, "开机连接", nil
}

func (a *application) backgroundID() string {
	if a.startup.attached != "" {
		return a.startup.attached
	}
	return clientserviceid.ID(a.startup.data, a.startup.name)
}

func (a *application) reloadBackground() {
	if a.closing || a.working {
		return
	}
	if a.hidden {
		a.apply(a.snapshot)
	} else {
		a.apply(a.controller.Snapshot())
	}
}

func backgroundState(phase string) string {
	switch phase {
	case "设备授权无效":
		return desktop.StateRevoked
	case "已连接":
		return desktop.StateConnected
	case "已断开":
		return desktop.StateIdle
	case "正在连接":
		return desktop.StateConnecting
	case "正在重新连接":
		return desktop.StateReconnecting
	case "等待网络":
		return desktop.StateOffline
	case "正在断开":
		return desktop.StateStopping
	default:
		return desktop.StateError
	}
}

// Overlay only the selected, idle controller profile. Active stays empty:
// closing this window never disconnects a session managed by Windows.
func (a *application) overlayBackground() {
	previous := a.startup.pid
	a.startup.pid = 0
	a.startup.needsUpdate = false
	if !a.managed() || a.startup.read == nil {
		a.stopWatch()
		if previous != 0 && a.page == "launch" {
			a.goHome()
			a.setNotice("连接已更新，请重新选择应用")
		}
		return
	}
	if !a.hidden && a.startup.stop == nil && !a.closing {
		a.startup.stop, _ = clientsvc.WatchStatus(func() { a.post(a.reloadBackground) })
	}
	a.snapshot.State, a.snapshot.Services = desktop.StateError, nil
	v, err := a.startup.read()
	if err == nil && v.Profile == a.backgroundID() {
		a.startup.pid = v.PID
		a.startup.needsUpdate = v.NeedsUpdate
		a.snapshot.State = backgroundState(v.Phase)
		if !v.NeedsUpdate && v.PID != 0 && a.snapshot.State == desktop.StateConnected {
			a.snapshot.Services = v.Services
		}
	}
	if a.page == "launch" && (previous != a.startup.pid || !slices.Contains(a.snapshot.Services, a.launchService)) {
		a.goHome()
		a.setNotice("连接已更新，请重新选择应用")
	}
}

// Recheck ownership on each action, including the second click after choosing
// an SSH identity. A cached row alone is not permission to use a local port.
func (a *application) confirmService(s desktop.Service) bool {
	if a.snapshot.State == desktop.StateRevoked || a.access.pending != nil {
		return false
	}
	if !a.managed() {
		if a.startupChanged() {
			return false
		}
		if a.hidden || a.controller.CanLaunch(s) {
			return true
		}
		a.goHome()
		a.setNotice("连接已更新，请重新选择应用")
		a.render()
		return false
	}
	if a.startup.read != nil {
		v, err := a.startup.read()
		if err == nil && !v.NeedsUpdate && v.Profile == a.backgroundID() &&
			v.PID != 0 && v.PID == a.startup.pid && v.Phase == "已连接" && slices.Contains(v.Services, s) {
			return true
		}
	}
	a.goHome()
	a.reloadBackground()
	a.setNotice("连接已更新，请重新选择应用")
	a.render()
	return false
}

func (a *application) showSSH(id string) {
	if a.managed() {
		for i, item := range a.snapshot.Services {
			if item.ID == id && (item.Kind == "ssh" || item.IsWindow()) {
				if a.viewer != nil {
					if a.viewer.service == item && !a.viewer.failed() {
						if a.viewer.preview {
							a.expandDashboard()
						}
						return
					}
					a.goHome()
				}
				sendMessage.Call(a.controls[idServices], 0x186, uintptr(i), 0)
				a.openService()
				return
			}
		}
	}
	a.setNotice("此应用暂不可用，请重新选择")
	a.render()
}

func serviceHint(s desktop.Service, list []desktop.Service) string {
	text := "选择打开方式"
	switch s.Kind {
	case "dashboard":
		return "只读看板 · 在懒狼中查看"
	case "browser":
		if s.Name == "家里的浏览器" {
			return "直接在懒狼中打开"
		}
		return "家里的浏览器"
	case "rdp":
		text = "远程桌面"
	case "ssh":
		text = "SSH 终端"
	case "http", "https":
		text = "网页 · 默认浏览器"
	case "udp":
		text = "复制地址使用"
	}
	for _, other := range list {
		if other.ID != s.ID && s.Name == other.Name && s.Kind == other.Kind {
			return text + " · " + s.LocalAddress
		}
	}
	return text
}

// OpenManagedService is called only for an explicit selection in the verified
// interactive tray. The service account never launches desktop applications.
func OpenManagedService(s desktop.Service) error {
	v, err := clientsvc.CurrentDesktop()
	if err != nil || v.NeedsUpdate || v.Phase != "已连接" || !slices.Contains(v.Services, s) || client.IsWindowKind(s.Kind) && !s.IsWindow() {
		return errors.New("连接已更新")
	}
	switch s.Kind {
	case "ssh", "browser", "dashboard":
		exe, err := os.Executable()
		if err != nil || !clientsvc.IsInstalledImage(exe) {
			return errors.New("无法确认懒狼安装位置")
		}
		cmd := exec.Command(exe, "-managed", "-ssh-service", s.ID)
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	case "rdp", "http", "https":
		// These tray actions bypass the main window. Ask the same verified
		// service instance to sync first, then re-resolve the exact grant.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := clientsvc.RecheckDevice(ctx, v.Profile, v.PID); err != nil {
			return errors.New("暂时无法核验设备授权")
		}
		now, err := clientsvc.CurrentDesktop()
		if err != nil || now.PID != v.PID || now.Profile != v.Profile || now.NeedsUpdate ||
			now.Phase != "已连接" || !slices.Contains(now.Services, s) {
			return errors.New("连接已更新")
		}
		return openNative(0, s, s.Kind, "", "")
	}
	return errors.New("请在主窗口选择打开方式")
}

func openNative(hwnd uintptr, s desktop.Service, kind, username, identity string) error {
	file, args, err := launchTarget(kind, s.LocalAddress, username)
	if err != nil {
		if kind == "ssh" {
			return errors.New("请输入有效的 SSH 用户名")
		}
		return errors.New("应用地址已失效，请重新连接")
	}
	if kind == "rdp" || kind == "ssh" {
		system, err := windows.GetSystemDirectory()
		if err != nil {
			return errors.New("无法找到系统客户端")
		}
		if kind == "ssh" {
			programFiles, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
			sshRoot, err := trustedOpenSSHRoot(system, programFiles)
			if err != nil {
				return err
			}
			file, args, err = sshTerminalCommand(system, sshRoot, s.LocalAddress, username, identity)
			if err != nil {
				if errors.Is(err, errSSHIdentityFile) {
					return err
				}
				return errors.New("无法打开系统终端，可复制地址后手动连接")
			}
		} else {
			file = filepath.Join(system, file)
			if _, err := os.Stat(file); err != nil {
				return errors.New("未找到远程桌面客户端，可复制地址使用其他应用")
			}
		}
	}
	var parameters *uint16
	if args != "" {
		parameters = utf(args)
	}
	r, _, _ := shellExecute.Call(hwnd, uintptr(unsafe.Pointer(utf("open"))), uintptr(unsafe.Pointer(utf(file))), uintptr(unsafe.Pointer(parameters)), 0, 1)
	if r <= 32 {
		return errors.New("无法打开应用，可复制地址后手动连接")
	}
	return nil
}

//go:build windows

package desktopui

import (
	"context"
	"errors"
	"unsafe"

	"lazywolf/internal/clientsvc"
	"lazywolf/internal/clienttray"
	"lazywolf/internal/desktop"
)

const (
	openingTray     = "正在打开托盘…"
	updatingStartup = "正在更改开机连接…"
)

// Only one saved profile can belong to the Windows service. Cache its
// identity for painting, never infer a tunnel state from the installation.
type startupState struct {
	data, name  string
	lookup      func(data, name string) bool
	read        func() (clientsvc.DesktopView, error)
	stop        func()
	pid         uint32
	needsUpdate bool
	attached    string // verified profile.id when no user profile is available
}

func (a *application) managed() bool {
	return a.snapshot.Active == "" && a.startup.name != "" && a.startup.name == a.snapshot.Selected
}

// Read local ownership metadata on idle snapshots, activation and explicit
// actions. Hidden layout tests use a synthetic lookup, never the real service.
func (a *application) refreshStartup() bool {
	if a.startup.lookup == nil || a.working || a.snapshot.Busy || a.snapshot.Active != "" {
		return false
	}
	old := a.startup.name
	a.startup.name = ""
	for _, profile := range a.snapshot.Profiles {
		if a.startup.lookup(a.startup.data, profile.Name) {
			a.startup.name = profile.Name
			break
		}
	}
	if old == a.startup.name {
		return false
	}
	if list := a.controls[idProfiles]; list != 0 {
		invalidateRect.Call(list, 0, 1)
	}
	return true
}

func (a *application) startupChanged() bool {
	before := a.managed()
	if !a.refreshStartup() {
		return false
	}
	changed := before != a.managed()
	if changed {
		a.setNotice("开机连接设置已变更，请确认后重试。")
	}
	a.reloadBackground()
	return changed
}

func (a *application) startupLabel() string {
	switch {
	case a.working && a.workingText == updatingStartup:
		return "正在更改…"
	case a.managed():
		return "开机自动连接，已开启"
	default:
		return "开机自动连接，已关闭"
	}
}

func (a *application) manageTray() {
	a.work(openingTray, func() error {
		if found, opened := clienttray.ShowInstalledMenu(); found {
			if !opened {
				return errors.New("未能打开菜单，请点击任务栏右下角的懒狼图标")
			}
			return nil
		}
		if err := clientsvc.Tray(true); err != nil {
			return errors.New("无法打开托盘，请确认后台服务已安装")
		}
		return nil
	}, nil)
}

func (a *application) paintStartupSwitch(d *drawItem, box rect) {
	track := a.kumo.line
	on := a.managed()
	if on {
		track = a.kumo.brand
	}
	if d.state&4 != 0 {
		track = a.kumo.hairline
	}
	if d.state&0x11 != 0 {
		ringedBox(d.dc, box, a.kumo.focusRing, a.kumo.base, a.s(8))
	}
	x, y := box.right-a.s(39), (box.bottom+box.top)/2-a.s(10)
	rounded(d.dc, rect{x, y, x + a.s(34), y + a.s(20)}, track, a.s(10))
	x += a.s(3)
	if on {
		x += a.s(14)
	}
	y += a.s(3)
	rounded(d.dc, rect{x, y, x + a.s(14), y + a.s(14)}, a.kumo.base, a.s(7))
}

func (a *application) canConfigureStartup() bool {
	s := a.snapshot
	return (a.page == "home" || a.page == "settings") && s.Selected != "" && a.startup.attached == "" &&
		(a.managed() || !a.needsAccessCheck() && a.access.pending == nil) &&
		(s.Active == "" || s.Active == s.Selected && s.State == desktop.StateConnected)
}

// Stop a manual session only after confirmation. A refused elevation must
// not strand it. Never reclaim the tunnel if setup already took ownership.
func handoffStartup(ctx context.Context, disconnect, configure func() error, managed func() bool, reconnect func() error) error {
	if err := disconnect(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	err := configure()
	if err == nil || ctx.Err() != nil || managed() {
		return err
	}
	if reconnect() != nil {
		return errors.New("未开启自动连接，请点「一键连接」重试")
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("已取消，正在恢复原连接")
	}
	return err
}

func (a *application) configureStartup() {
	if !a.canConfigureStartup() || a.working || a.snapshot.Busy || a.disconnecting {
		return
	}
	enable := !a.managed()
	if enable && a.startup.name != "" {
		a.setNotice("请先关闭「" + displayProfile(a.startup.name) + "」的开机连接。")
		a.render()
		return
	}
	active := a.snapshot.Active
	hwnd, data, name := a.hwnd, a.startup.data, a.snapshot.Selected
	title := "开启开机连接？"
	body := "现在连接「" + displayProfile(name) + "」，以后开机自动连接。关闭窗口不会断开，可在任务栏托盘查看状态或断开连接。\n\n开启和关闭此功能都需要管理员确认。"
	done := "开机连接已开启，可在托盘查看状态"
	if active != "" {
		body = "「" + displayProfile(name) + "」会短暂断开，再由 Windows 自动连接。正在使用的应用可能需要重开。\n\n接下来需要管理员确认。继续吗？"
	}
	if !enable {
		title = "关闭开机连接？"
		body = "将断开「" + displayProfile(name) + "」的后台连接，保留本机设置。以后可手动连接。\n\n关闭此功能需要管理员确认。"
		done = "开机连接已关闭，已恢复手动连接"
	}
	answer, _, _ := messageBox.Call(hwnd, uintptr(unsafe.Pointer(utf(body))), uintptr(unsafe.Pointer(utf(title))), 0x144)
	// The modal dialog pumps activation messages. Do not apply an outdated
	// decision if another instance changed ownership in the meantime.
	if answer != 6 || a.closing || a.working || a.snapshot.Busy || a.disconnecting || !a.canConfigureStartup() ||
		name != a.snapshot.Selected || active != a.snapshot.Active || a.startupChanged() || enable == a.managed() {
		return
	}
	ctx, controller := a.ctx, a.controller
	a.work(updatingStartup, func() error {
		configure := func() error { return clientsvc.Configure(hwnd, data, name, enable) }
		if active == "" {
			return configure()
		}
		return handoffStartup(ctx, controller.Disconnect, configure,
			func() bool { return clientsvc.Managed(data, name) },
			func() error { return controller.Connect(ctx) })
	}, func() {
		if a.page == "settings" {
			a.toast(done)
			return
		}
		a.goHome()
		a.toast(done)
	})
}

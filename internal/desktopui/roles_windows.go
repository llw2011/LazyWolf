//go:build windows

package desktopui

import (
	"context"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/localhostrole"
	"lazywolf/internal/rolemaintenance"
)

const (
	idLocalRoles = 270 + iota
	idCreateNetwork
	idRolesRefresh
	idRelaySettings
	idRemoveHost
	idRemoveRelay
	idOpenRelay
	idHomeManager
)

type localRoles struct {
	rolemaintenance.Overview
	ready, checking, confirming, fromRoles bool
	fromSettings                           bool
	cancel                                 context.CancelFunc
	request                                chan struct{}
	done                                   chan struct{}
}

func (v localRoles) target(id int) rolemaintenance.Info {
	switch id {
	case idRemoveHost:
		return v.HostInstall
	case idRemoveRelay:
		return v.RelayInstall
	}
	return rolemaintenance.Info{}
}

func (v localRoles) canManage() bool {
	return v.HostEntry() == rolemaintenance.Manage
}

func (v localRoles) hostAction() string {
	switch v.HostEntry() {
	case rolemaintenance.Manage:
		return "打开管理"
	case rolemaintenance.Inactive:
		return "管理家庭主机"
	case rolemaintenance.NoInstall:
		return "创建我的网络"
	}
	return ""
}

func (v *localRoles) stop() {
	if v.cancel != nil {
		v.cancel()
		v.cancel = nil
	}
}

func (a *application) openRoles() {
	fromSettings := a.page == "settings" || a.page == "share" && a.roles.fromSettings
	a.roles.stop()
	a.page = "roles"
	a.roles = localRoles{fromSettings: fromSettings}
	a.setNotice("")
	a.refreshRoles()
	a.focus(idBack)
}

func (a *application) showingRoles() bool {
	return (a.page == "roles" || a.page == "home") && !a.closing && a.viewer == nil
}

func (a *application) refreshRoles() {
	if !a.showingRoles() || a.working || a.roles.confirming {
		return
	}
	if a.hidden {
		a.roles.ready, a.roles.checking = true, false
		a.roles.Overview = rolemaintenance.Overview{
			Host:     rolemaintenance.Runtime{State: rolemaintenance.Absent},
			Relay:    rolemaintenance.Runtime{State: rolemaintenance.Absent},
			Embedded: rolemaintenance.Runtime{State: rolemaintenance.Absent},
			Console:  localhostrole.Missing,
		}
		if a.page == "roles" {
			a.render()
		}
		return
	}
	if a.roles.cancel == nil {
		ctx, cancel := context.WithCancel(a.ctx)
		request, done := make(chan struct{}, 1), make(chan struct{})
		a.roles.cancel, a.roles.request, a.roles.done = cancel, request, done
		go func() {
			defer close(done)
			monitorRoles(ctx, request, rolemaintenance.Watch, rolemaintenance.Observe, func(status rolemaintenance.Overview) {
				a.post(func() {
					if ctx.Err() != nil || !a.showingRoles() {
						return
					}
					a.roles.Overview = status
					a.roles.checking, a.roles.ready = false, true
					a.render()
				})
			})
		}()
	} else {
		queueRoles(a.roles.request)
	}
	// Focus changes queue a background refresh. Keep the last verified
	// home action usable while the click handler rechecks its target.
	a.roles.checking = a.page == "roles" || !a.roles.ready
	if a.page == "roles" {
		a.render()
	}
}

func queueRoles(request chan struct{}) {
	select {
	case request <- struct{}{}:
	default:
	}
}

// One reader per visible page. Changes arriving during inspection invalidate
// that result, including very rapid stop/start or install/uninstall pairs.
func monitorRoles(ctx context.Context, request chan struct{}, watch func(context.Context, func()) error,
	read func(context.Context) rolemaintenance.Overview, emit func(rolemaintenance.Overview)) {
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		if err := watch(ctx, func() { queueRoles(request) }); err != nil && ctx.Err() == nil {
			// SCM unavailable: activation and explicit refresh still work.
			queueRoles(request)
		}
	}()
	var cancelExit context.CancelFunc
	defer func() {
		if cancelExit != nil {
			cancelExit()
		}
		<-closed
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-request:
		}
		for ctx.Err() == nil {
			status := read(ctx)
			select {
			case <-request:
				continue
			case <-ctx.Done():
				return
			default:
			}
			if cancelExit != nil {
				cancelExit()
			}
			cancelExit = watchManualRoles(ctx, status, request)
			emit(status)
			break
		}
	}
}

func watchManualRoles(ctx context.Context, status rolemaintenance.Overview, request chan struct{}) context.CancelFunc {
	exitCtx, cancel := context.WithCancel(ctx)
	for _, pid := range []uint32{status.Host.ForegroundPID, status.Relay.ForegroundPID} {
		if pid != 0 {
			go func() {
				if rolemaintenance.WatchExit(exitCtx, pid) {
					queueRoles(request)
				}
			}()
		}
	}
	return cancel
}

func (a *application) openRoleConsole(settings bool) {
	if a.hidden || !a.roles.canManage() {
		return
	}
	target := localhostrole.ConsoleURL
	if settings {
		target += "#/settings"
	}
	ctx, hwnd := a.ctx, a.hwnd
	a.workResult("正在核对本机管理页…", func() error {
		return localhostrole.Ready(ctx)
	}, func(err error) {
		if err != nil || !a.showingRoles() || !a.roles.canManage() {
			a.setNotice("家庭主机状态已变化，请重试")
			a.refreshRoles()
			return
		}
		url, _ := windows.UTF16PtrFromString(target)
		if windows.ShellExecute(windows.Handle(hwnd), nil, url, nil, nil, windows.SW_NORMAL) != nil {
			a.setNotice("无法打开浏览器，请从开始菜单打开「懒狼管理」")
		} else {
			a.toast("已在浏览器中打开懒狼管理")
		}
	})
}

func confirmRoleRemoval(role rolemaintenance.Role, ask func(string, string) bool) bool {
	var effect string
	switch role {
	case rolemaintenance.Relay:
		effect = "依赖它的设备将无法通过这台电脑中转。"
	case rolemaintenance.Host:
		effect = "这台电脑的管理后台将关闭，使用这个网络的设备将无法连接。"
	default:
		return false
	}
	name := role.Label()
	return ask("卸载本机的"+name+"？", effect+"\n\n已加入其他网络的客户端会保留。继续吗？") &&
		ask("再次确认卸载"+name, "将先备份并校验数据，失败就停止。\n\n确定从这台电脑卸载"+name+"吗？")
}

func (a *application) roleAction(id int) {
	if a.working || a.snapshot.Busy || a.closing || a.disconnecting || a.roles.confirming {
		return
	}
	empty := a.page == "home" && len(a.snapshot.Profiles) == 0
	switch id {
	case idHomeManager:
		a.manageHomeComponent()
	case idOpenRelay:
		if a.page == "roles" && !a.roles.checking {
			a.openRelayPanel()
		}
	case idLocalRoles:
		if empty || a.page == "settings" {
			a.openRoles()
		}
	case idCreateNetwork:
		if empty && a.roles.entry().action == homeNew || a.page == "roles" && a.roles.ready && !a.roles.checking && a.roles.hostAction() != "" {
			if !empty && a.roles.canManage() {
				a.openRoleConsole(false)
				return
			}
			a.roles.fromRoles = a.page == "roles"
			a.showShare()
		}
	case idRelaySettings:
		if a.page == "roles" && a.roles.ready && !a.roles.checking {
			a.openRoleConsole(true)
		}
	case idRolesRefresh:
		if a.page == "roles" && !a.roles.checking {
			a.setNotice("")
			a.refreshRoles()
		}
	case idRemoveHost, idRemoveRelay:
		info := a.roles.target(id)
		if a.hidden || a.page != "roles" || a.roles.checking || !a.roles.ready || !info.CanRemove() {
			return
		}
		a.roles.confirming = true
		yes := confirmRoleRemoval(info.Role, func(title, body string) bool {
			// Default to No on both prompts, including when Enter is held.
			answer, _, _ := messageBox.Call(a.hwnd, uintptr(unsafe.Pointer(utf(body))), uintptr(unsafe.Pointer(utf(title))), 0x134)
			return answer == 6
		})
		a.roles.confirming = false
		if !yes || a.page != "roles" || a.closing {
			a.refreshRoles()
			return
		}
		ctx, hwnd := a.ctx, a.hwnd
		a.roles.stop()
		done := a.roles.done
		var backup string
		a.workResult("正在检查使用情况、备份并卸载…", func() error {
			var err error
			if done != nil {
				<-done
			}
			backup, err = rolemaintenance.Remove(ctx, hwnd, info)
			return err
		}, func(err error) {
			a.refreshRoles()
			msg := "已卸载本机的" + info.Role.Label() + "。"
			if err != nil {
				msg = err.Error()
			}
			if backup != "" {
				msg += "\n\n备份位置\n" + backup
			}
			icon := uintptr(0x40)
			if err != nil {
				icon = 0x30
			}
			messageBox.Call(a.hwnd, uintptr(unsafe.Pointer(utf(msg))), uintptr(unsafe.Pointer(utf("本机组件"))), icon)
		})
	}
}

func (a *application) renderRoles(busy bool) {
	if a.page != "roles" {
		if !a.showingRoles() {
			a.roles.stop()
		}
		setText(a.controls[idCreateNetwork], "开始创建")
		if a.page == "home" {
			setText(a.controls[idHomeManager], a.roles.entry().button)
			enabled(a.controls[idHomeManager], a.roles.homeManager() && !busy && !a.roles.checking)
		}
		return
	}
	v := a.roles
	ready := !busy && v.ready && !v.checking && !v.confirming
	enabled(a.controls[idRolesRefresh], ready)
	enabled(a.controls[idRemoveHost], ready && v.HostInstall.CanRemove())
	enabled(a.controls[idRemoveRelay], ready && v.RelayInstall.CanRemove())
	enabled(a.controls[idRelaySettings], ready && v.canManage())
	enabled(a.controls[idOpenRelay], ready && rolemaintenance.CanManageRelay(v.Overview))
	enabled(a.controls[idCreateNetwork], ready && v.hostAction() != "")
	setText(a.controls[idCreateNetwork], v.hostAction())
	if v.checking {
		setText(a.controls[idRolesRefresh], "检查中…")
	} else {
		setText(a.controls[idRolesRefresh], "刷新")
	}
}

func (a *application) roleRowY(n int32) int32 {
	return 134 + n*min(int32(112), max(int32(76), (a.height-175)/3))
}

func (a *application) layoutRoles(x, w int32) {
	a.position(idRolesRefresh, x+w-110, 26, 110, 34)
	a.position(idCreateNetwork, x+w-142, a.roleRowY(0), 142, 34)
	a.position(idRemoveHost, x+w-142, a.roleRowY(0)+39, 142, 32)
	a.position(idRelaySettings, x+w-142, a.roleRowY(1), 142, 34)
	a.position(idOpenRelay, x+w-142, a.roleRowY(2), 142, 34)
	y := a.roleRowY(2)
	if rolemaintenance.CanManageRelay(a.roles.Overview) {
		y += 39
	}
	a.position(idRemoveRelay, x+w-142, y, 142, 32)
}

func (v localRoles) detail(index int, state rolemaintenance.Runtime) string {
	switch state.State {
	case rolemaintenance.Running:
		if index == 1 {
			return "已启用 · TCP " + strconv.Itoa(int(state.Port))
		}
		if state.ForegroundPID != 0 {
			return "运行中 · 手动启动"
		}
		if index == 0 && !v.canManage() {
			return "运行中 · 请从原管理地址打开"
		}
		return "运行中"
	case rolemaintenance.Changing:
		return "正在切换状态…"
	case rolemaintenance.Stopped:
		if index == 1 {
			if v.Host.State == rolemaintenance.Stopped {
				return "家庭主机已停止"
			}
			return "未启用"
		}
		return "已停止"
	case rolemaintenance.Absent:
		switch index {
		case 1:
			return "随家庭主机提供"
		case 2:
			if v.Embedded.State == rolemaintenance.Running {
				return "未单独安装 · 已有内置中继"
			}
			return "未单独安装"
		}
		return "未安装"
	}
	if index == 1 && v.canManage() {
		return "状态待确认 · 请查看连接模式"
	}
	return "暂时无法确认，请刷新状态"
}

func (a *application) paintRoles(dc uintptr, x, w int32) {
	line := func(s string, y, width int32, font, color uintptr) {
		paintText(dc, s, rect{a.s(x), a.s(y), a.s(x + width), a.s(y + 30)}, font, color, 0x24|0x8000)
	}
	line("本机组件", 66, w, a.titleFont, a.kumo.textStrong)
	line("查看、启动或卸载这台电脑上的家庭主机和中继。", 104, w, a.smallFont, a.kumo.textSubtle)
	v := a.roles
	if !v.ready {
		line("正在检查这台电脑…", 140, w, a.font, a.kumo.textSubtle)
		return
	}
	names := [...]string{"家庭主机", "内置中继", "独立中继"}
	for i, item := range []rolemaintenance.Runtime{v.Host, v.Embedded, v.Relay} {
		y := a.roleRowY(int32(i))
		title := names[i]
		if item.Version != "" {
			title += "  " + item.Version
		}
		color := a.kumo.textSubtle
		if item.State == rolemaintenance.Running {
			color = a.kumo.textSuccess
		}
		line(title, y, w-150, a.strongFont, a.kumo.textStrong)
		line(v.detail(i, item), y+29, w-150, a.smallFont, color)
	}
}

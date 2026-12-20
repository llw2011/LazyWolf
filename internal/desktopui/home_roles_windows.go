//go:build windows

package desktopui

import (
	"context"
	"errors"

	"lazywolf/internal/rolemaintenance"
)

type homeAction uint8

const (
	homeChecking homeAction = iota
	homeNew
	homeHost
	homeStopped
	homeRelay
	homeComponents
)

type homeEntry struct {
	action                homeAction
	title, detail, button string
}

// Determine the main action independently of the selected connection. An
// embedded relay always belongs to the local home, never a second installation.
func (v localRoles) entry() homeEntry {
	if !v.ready {
		return homeEntry{homeChecking, "正在检查这台电脑…", "稍等片刻，马上就能选择连接或分享。", ""}
	}
	h, r := v.HostEntry(), v.RelayEntry()
	if h == rolemaintenance.NoInstall && r == rolemaintenance.NoInstall {
		return homeEntry{homeNew, "创建我的网络", "在这台电脑上安装家庭主机，把网页、远程桌面或文件夹分享给家人。", "创建我的网络"}
	}
	if h != rolemaintenance.NoInstall && r != rolemaintenance.NoInstall {
		return homeEntry{homeComponents, "本机有多个组件", "家庭主机和独立中继可分别管理。", "管理本机组件"}
	}
	switch h {
	case rolemaintenance.Manage:
		detail := "家人可以通过邀请打开这台电脑上的应用。在管理页添加应用、邀请设备。"
		if v.EmbeddedEntry() == rolemaintenance.Manage {
			detail = "家人可以通过邀请打开这台电脑上的应用。内置中继已启用，可在管理页调整。"
		}
		return homeEntry{homeHost, "家庭主机运行中", detail, "管理家庭主机"}
	case rolemaintenance.Inactive:
		return homeEntry{homeStopped, "家庭主机已停止", "启动后，家人才能打开这台电脑上的应用。", "管理家庭主机"}
	case rolemaintenance.Review:
		return homeEntry{homeComponents, "本机有家庭主机记录", v.detail(0, v.Host), "查看本机组件"}
	}
	if r == rolemaintenance.Manage || r == rolemaintenance.Inactive {
		title := "独立中继运行中"
		if r == rolemaintenance.Inactive {
			title = "独立中继已停止"
		}
		return homeEntry{homeRelay, title, "查看配对状态，可能需要管理员确认。", "管理独立中继"}
	}
	return homeEntry{homeComponents, "本机有中继记录", v.detail(2, v.Relay), "查看本机组件"}
}

func (v localRoles) homeManager() bool {
	return v.entry().action > homeNew
}

func (a *application) manageHomeComponent() {
	if a.page != "home" || a.roles.checking {
		return
	}
	switch a.roles.entry().action {
	case homeHost:
		a.openRoleConsole(false)
	case homeStopped:
		a.roles.fromRoles = false
		a.showShare()
	case homeRelay:
		a.openRelayPanel()
	case homeComponents:
		a.openRoles()
	}
}

func (a *application) openRelayPanel() {
	if a.hidden || !rolemaintenance.CanManageRelay(a.roles.Overview) {
		return
	}
	ctx := a.ctx
	a.workResult("正在打开独立中继…", func() error {
		return rolemaintenance.OpenRelayManager(ctx)
	}, func(err error) {
		switch {
		case err == nil:
			a.toast("已请求打开独立中继管理")
		case errors.Is(err, context.Canceled):
			a.setNotice("已取消打开独立中继管理")
		default:
			a.setNotice("无法打开中继管理，请在「本机组件」刷新状态。")
			a.refreshRoles()
		}
	})
}

func (a *application) welcomeLayout(f homeGeometry) (topA, heightA, topB, heightB int32) {
	topA, heightA = f.emptyTop, f.emptyHeight
	topB = topA + heightA + 12
	heightB = 132
	if a.height < 500 {
		heightB = 112
	}
	return
}

func (a *application) layoutWelcome(x, w int32, f homeGeometry) {
	topA, heightA, topB, heightB := a.welcomeLayout(f)
	a.position(idAdd, x+24, topA+heightA-50, 160, 40)
	main, bh := idHomeManager, int32(38)
	if heightB < 120 {
		bh = 32
	}
	if a.roles.entry().action == homeNew {
		main = idCreateNetwork
	}
	a.position(main, x+24, topB+heightB-bh-10, 170, bh)
	a.position(idLocalRoles, x+w-24-104, topB+heightB-bh-10, 104, bh)
}

func (a *application) paintWelcome(dc uintptr, x, w int32, f homeGeometry) {
	topA, heightA, topB, heightB := a.welcomeLayout(f)
	a.paintCard(dc, x, topA, w, heightA)
	a.paintCard(dc, x, topB, w, heightB)
	line := func(text string, left, y, width int32, font, color uintptr) {
		paintText(dc, text, rect{a.s(left), a.s(y), a.s(left + width), a.s(y + 28)}, font, color, 0x24|0x8000)
	}
	if heightA >= 158 {
		line("连接另一台电脑", x+24, topA+20, w-48, a.cardFont, a.kumo.textStrong)
		line("打开另一台电脑分享给你的网页、远程桌面或文件。", x+24, topA+54, w-48, a.font, a.kumo.textDefault)
		line("先在另一台电脑的「懒狼管理」复制邀请，再粘贴到这里。", x+24, topA+84, w-48, a.smallFont, a.kumo.textSubtle)
	} else {
		line("连接另一台电脑", x+24, topA+12, w-48, a.cardFont, a.kumo.textStrong)
		line("打开另一台电脑分享给你的网页、远程桌面或文件。", x+24, topA+42, w-48, a.font, a.kumo.textDefault)
	}
	v := a.roles.entry()
	titleY, detailY := int32(14), int32(48)
	if heightB < 120 {
		titleY, detailY = 8, 34
	}
	line(v.title, x+24, topB+titleY, w-48, a.cardFont, a.kumo.textStrong)
	line(v.detail, x+24, topB+detailY, w-48, a.font, a.kumo.textDefault)
}

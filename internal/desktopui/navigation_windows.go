//go:build windows

package desktopui

import (
	"strings"
	"unsafe"

	legal "lazywolf"
)

// The license page is independent of enrollment and the update service.
// Set the text only on a tab change, so background status events preserve
// both the selection and the scroll position of long documents.
func (a *application) showLicense(id int) {
	if id == idNavLicenses {
		if a.page == "licenses" {
			a.focus(idLicenseText)
			return
		}
		id = idLicenseProject
	} else if a.page != "licenses" {
		return
	}
	if a.page != "licenses" || a.licenseTab != id {
		doc := legal.License
		if id == idLicenseThirdParty {
			doc = legal.ThirdPartyNotices
		}
		a.page, a.licenseTab = "licenses", id
		a.setNotice("")
		a.render()
		doc = strings.ReplaceAll(doc, "\r\n", "\n")
		setText(a.controls[idLicenseText], strings.ReplaceAll(doc, "\n", "\r\n"))
		invalidateRect.Call(a.controls[idLicenseProject], 0, 0)
		invalidateRect.Call(a.controls[idLicenseThirdParty], 0, 0)
	}
	a.focus(idLicenseText)
}

func (a *application) showSettings() {
	a.page = "settings"
	a.setNotice("")
	a.render()
	a.focus(idPurpose)
}

// The sidebar "分享本机" entry covers both sharing paths: publishing local apps
// to the selected network, or installing/managing this computer's own host.
func (a *application) openShareNav() {
	if a.working || a.closing || a.disconnecting || a.snapshot.Busy {
		return
	}
	if a.snapshot.Selected != "" && len(a.snapshot.Profiles) > 0 {
		a.openPublish()
		return
	}
	if a.page != "share" {
		a.showShare()
	}
}

func (a *application) navigateBack() {
	if a.page == "share" && a.roles.fromRoles && !a.working {
		a.openRoles()
		return
	}
	if a.page == "publish" && a.publish.draft != nil && !a.working {
		a.discardDraft()
		a.setNotice("")
		a.render()
		a.focus(idPublishList)
		return
	}
	if a.page == "purpose" && a.fromPublish && !a.working {
		a.goHome()
		a.openPublish()
		return
	}
	nested := a.page == "advanced" || a.page == "purpose" || a.page == "roles" && a.roles.fromSettings
	a.goHome()
	if nested && !a.working && a.snapshot.Selected != "" {
		a.showSettings()
	}
}

func (a *application) settingsRowH() int32 {
	return min(int32(68), max(int32(34), (a.height-180)/5))
}

func (a *application) layoutSettings(x, w int32) {
	rowH := a.settingsRowH()
	bh := min(int32(36), rowH-2)
	for i, id := range []int{idStartup, idPurpose, idManual, idImport, idRemove} {
		y := 140 + rowH*int32(i) + (rowH-bh)/2
		bw := int32(118)
		if id == idStartup {
			bw = 72
		}
		a.position(id, x+w-20-bw, y, bw, bh)
	}
}

func (a *application) paintSettings(dc uintptr, x, w int32) {
	paintText(dc, "连接设置", rect{a.s(x), a.s(62), a.s(x + w), a.s(96)}, a.titleFont, a.kumo.textStrong, 0x24|0x8000)
	paintText(dc, "这个连接的开机行为、用途和本机高级选项。", rect{a.s(x), a.s(100), a.s(x + w), a.s(124)}, a.smallFont, a.kumo.textSubtle, 0x24|0x8000)
	rowH := a.settingsRowH()
	cardH := rowH * 5
	a.paintCard(dc, x, 140, w, cardH)
	rows := []struct {
		id             int
		title, hint    string
	}{
		{idStartup, "开机自动连接", "Windows 开机时自动连接这个网络，关闭窗口不会断开。"},
		{idPurpose, "连接用途", "查看当前用途，或向管理员申请切换。"},
		{idManual, "手动转发", "把本机端口转发到这台电脑上的服务（高级）。"},
		{idImport, "导入配置", "从配置文件添加连接（高级）。"},
		{idRemove, "移除连接", "仅从这台电脑移除连接记录，不会撤销服务器上的设备。"},
	}
	if a.snapshot.Active != "" {
		rows[2].hint, rows[3].hint, rows[4].hint = "断开连接后可设置", "断开连接后可导入", "断开连接后可移除"
	} else if a.managed() {
		rows[2].hint, rows[4].hint = "关闭开机连接后可设置", "关闭开机连接后可移除"
	}
	for i, row := range rows {
		y := 140 + rowH*int32(i)
		if rowH >= 44 {
			mid := y + rowH/2 + 2
			paintText(dc, row.title, rect{a.s(x + 20), a.s(y + 6), a.s(x + w - 160), a.s(mid)}, a.strongFont, a.kumo.textStrong, 0x24|0x8000)
			paintText(dc, row.hint, rect{a.s(x + 20), a.s(mid), a.s(x + w - 160), a.s(y + rowH - 4)}, a.smallFont, a.kumo.textSubtle, 0x24|0x8000)
		} else {
			paintText(dc, row.title, rect{a.s(x + 20), a.s(y + 2), a.s(x + w - 160), a.s(y + rowH - 2)}, a.strongFont, a.kumo.textStrong, 0x24|0x8000)
		}
		if i < len(rows)-1 {
			line := rect{a.s(x + 20), a.s(y + rowH - 1), a.s(x + w - 20), a.s(y + rowH)}
			fillRect.Call(dc, uintptr(unsafe.Pointer(&line)), a.kumo.hairline)
		}
	}
}

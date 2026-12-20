//go:build windows

package desktopui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unsafe"

	"lazywolf/internal/phoneprivacy"
)

const (
	idPhonePrivacy = 140 + iota
	idPhoneDevices
	idPhoneRefreshDevices
	idPhoneScan
	idPhonePickADB
	idPhoneSearch
	idPhonePackages
	idPhoneDetails
	idPhoneDisable
	idPhoneRestore
	idPhoneUninstall
	idPhoneAudit
)

type phonePrivacyClient interface {
	Devices(context.Context) ([]phoneprivacy.Device, error)
	Scan(context.Context, string) (phoneprivacy.Snapshot, error)
	Plan(context.Context, phoneprivacy.Snapshot, string, phoneprivacy.Action) (phoneprivacy.Plan, error)
	Apply(context.Context, phoneprivacy.Plan) (phoneprivacy.Record, error)
	Audit(context.Context, phoneprivacy.Snapshot, string) (phoneprivacy.Audit, error)
}

type phonePrivacyState struct {
	dataDir, adbPath, serial string
	client                   phonePrivacyClient
	devices                  []phoneprivacy.Device
	scan                     *phoneprivacy.Snapshot
	rows                     []phoneprivacy.Package
	titleCounts              map[string]int
	selected                 string
	audit                    *phoneprivacy.Audit
	// These seams keep native tests entirely synthetic. Production always uses
	// the bounded ADB manager and an explicit, default-No confirmation dialog.
	makeClient func(string, string) (phonePrivacyClient, error)
	confirm    func(string, string) bool
}

func makePhoneClient(adbPath, dataDir string) (phonePrivacyClient, error) {
	if adbPath == "" {
		var err error
		adbPath, err = phoneprivacy.DiscoverADB()
		if err != nil {
			return nil, err
		}
	}
	return phoneprivacy.New(adbPath, dataDir)
}

func (a *application) createPhoneControls(instance uintptr) error {
	makeControl := func(id int, class, caption string, style, ex uintptr) error {
		h, _, _ := createWindow.Call(ex, uintptr(unsafe.Pointer(utf(class))), uintptr(unsafe.Pointer(utf(caption))), 0x40000000|0x10000000|0x10000|style, 0, 0, 10, 10, a.hwnd, uintptr(id), instance, 0)
		if h == 0 {
			return errors.New("无法打开手机应用清理")
		}
		a.controls[id] = h
		sendMessage.Call(h, 0x30, a.font, 1)
		return nil
	}
	for _, b := range []struct {
		id   int
		text string
	}{
		{idPhonePrivacy, "手机应用清理"}, {idPhoneRefreshDevices, "查找手机"},
		{idPhoneScan, "扫描应用"}, {idPhonePickADB, "定位工具…"},
		{idPhoneDisable, "停用应用"}, {idPhoneRestore, "恢复应用"}, {idPhoneUninstall, "卸载应用"},
		{idPhoneAudit, "查看详情"},
	} {
		if err := makeControl(b.id, "BUTTON", b.text, 0xb, 0); err != nil {
			return err
		}
	}
	if err := makeControl(idPhoneDevices, "COMBOBOX", "", 0x3|0x10|0x200|0x200000, 0); err != nil {
		return err
	}
	styleCombo(a.controls[idPhoneDevices], a.dpi)
	a.replacePhoneDevices(nil)
	// The native EDIT owns text, caret, selection and IME. Its surrounding frame
	// is painted by the page, matching the other rounded controls on every theme.
	if err := makeControl(idPhoneSearch, "EDIT", "", 0x80, 0); err != nil {
		return err
	}
	sendMessage.Call(a.controls[idPhoneSearch], 0xc5, 256, 0)
	sendMessage.Call(a.controls[idPhoneSearch], 0x1501, 1, uintptr(unsafe.Pointer(utf("搜索应用名或包名"))))
	if err := makeControl(idPhonePackages, "LISTBOX", "", 0x200000|0x10|0x40|0x100|1, 0); err != nil {
		return err
	}
	sendMessage.Call(a.controls[idPhonePackages], 0x1a0, 0, signed(a.s(62)))
	if err := makeControl(idPhoneDetails, "EDIT", "", 0x4|0x40|0x800|0x200000, 0); err != nil {
		return err
	}
	sendMessage.Call(a.controls[idPhoneDetails], 0xc5, 65536, 0)
	return nil
}

type phoneGeometry struct{ back, title, devices, search, list, listHeight, details, detailHeight, actions int32 }

func (a *application) phoneLayout() phoneGeometry {
	density := min(int32(160), max(int32(0), a.height-430))
	y := func(compact, normal int32) int32 { return compact + (normal-compact)*density/160 }
	f := phoneGeometry{back: y(10, 28), title: y(44, 83), devices: y(96, 144), search: y(136, 192), list: y(178, 238), actions: a.height - 98, detailHeight: y(72, 112)}
	f.listHeight = max(56, f.actions-f.list-f.detailHeight-24)
	f.details = f.list + f.listHeight + 12
	return f
}

func (a *application) phoneSearchBounds() rect {
	f := a.phoneLayout()
	return rect{312, f.search, a.width - 160, f.search + 34}
}

func (a *application) phoneDetailsBounds() rect {
	f := a.phoneLayout()
	if a.page == "phone-audit" {
		return rect{260, f.devices, a.width - 36, a.height - 64}
	}
	return rect{260, f.details, a.width - 36, f.details + f.detailHeight}
}

func (a *application) layoutPhone() {
	x, w := int32(260), a.width-296
	f := a.phoneLayout()
	if a.page == "phone" || a.page == "phone-audit" {
		a.position(idBack, x, f.back, 80, 30)
	}
	a.position(idPhonePickADB, x+w-112, f.back, 112, 30)
	a.position(idPhoneDevices, x, f.devices, max(120, w-124), 180)
	a.position(idPhoneRefreshDevices, x+w-112, f.devices, 112, 32)
	a.position(idPhoneScan, x+w-112, f.search, 112, 34)
	search := a.phoneSearchBounds()
	a.position(idPhoneSearch, search.left+10, search.top+8, search.right-search.left-20, 18)
	a.position(idPhonePackages, x, f.list, w, f.listHeight)
	details := a.phoneDetailsBounds()
	a.position(idPhoneDetails, details.left+10, details.top+8, details.right-details.left-20, details.bottom-details.top-16)
	bw := (w - 30) / 4
	a.position(idPhoneDisable, x, f.actions, bw, 42)
	a.position(idPhoneRestore, x+bw+10, f.actions, bw, 42)
	a.position(idPhoneAudit, x+2*(bw+10), f.actions, bw, 42)
	a.position(idPhoneUninstall, x+3*(bw+10), f.actions, w-3*(bw+10), 42)
}

func (a *application) renderPhone(busy bool) {
	phone := a.page == "phone"
	for id := idPhoneDevices; id <= idPhoneAudit; id++ {
		visible(a.controls[id], phone)
		enabled(a.controls[id], phone && !busy)
	}
	needADB := phone && a.phone.client == nil
	visible(a.controls[idPhonePickADB], needADB)
	enabled(a.controls[idPhonePickADB], needADB && !busy)
	visible(a.controls[idPhonePackages], phone && len(a.phone.rows) > 0)
	if a.page == "phone-audit" {
		visible(a.controls[idPhoneDetails], true)
		enabled(a.controls[idPhoneDetails], !busy)
	}
	enabled(a.controls[idPhonePrivacy], !busy)
	enabled(a.controls[idPhoneScan], phone && !busy && a.phone.serial != "" && a.phone.client != nil)
	enabled(a.controls[idPhoneSearch], phone && !busy && a.phone.scan != nil)
	selected, ok := a.phoneSelected()
	current := a.phone.scan != nil && a.phone.scan.Serial == a.phone.serial
	enabled(a.controls[idPhoneDisable], phone && !busy && current && ok && selected.CanDisable)
	enabled(a.controls[idPhoneRestore], phone && !busy && current && ok && (selected.CanRestore || selected.NeedsRecoveryReview))
	setText(a.controls[idPhoneRestore], "恢复应用")
	if ok && selected.NeedsRecoveryReview {
		setText(a.controls[idPhoneRestore], "核对恢复")
	}
	enabled(a.controls[idPhoneUninstall], phone && !busy && current && ok && selected.CanUninstall)
	enabled(a.controls[idPhoneAudit], phone && !busy && current && ok && selected.Installed)
	setText(a.controls[idPhoneScan], "扫描应用")
	if current {
		setText(a.controls[idPhoneScan], "重新扫描")
	}
	setText(a.controls[idPhoneRefreshDevices], "查找手机")
	setText(a.controls[idPhoneAudit], "查看详情")
	if a.working && a.workingText == "正在扫描手机…" {
		setText(a.controls[idPhoneScan], "正在扫描…")
	} else if a.working && a.workingText == "正在查找 USB 手机…" {
		setText(a.controls[idPhoneRefreshDevices], "正在查找…")
	} else if a.working && a.workingText == "正在读取权限与静态端点…" {
		setText(a.controls[idPhoneAudit], "正在读取…")
	}
	a.updatePhoneActionHints(selected, ok, current)
}

// Disabled native buttons cannot explain themselves, so the tooltip carries
// the reason a phone action is unavailable for the current selection.
func (a *application) updatePhoneActionHints(selected phoneprivacy.Package, ok, current bool) {
	if a.page != "phone" {
		return
	}
	disable, restore, uninstall, audit := "先选择手机并扫描应用，再选择要处理的应用。",
		"先选择手机并扫描应用，再选择要处理的应用。",
		"先选择手机并扫描应用，再选择要处理的应用。",
		"先选择手机并扫描应用，再选择要处理的应用。"
	if a.phone.scan != nil && a.phone.serial != "" {
		switch {
		case !current:
			disable, restore, uninstall, audit = "手机已变化，请重新扫描应用。",
				"手机已变化，请重新扫描应用。", "手机已变化，请重新扫描应用。", "手机已变化，请重新扫描应用。"
		case !ok:
			disable, restore, uninstall, audit = "先在上方列表选择一个应用。",
				"先在上方列表选择一个应用。", "先在上方列表选择一个应用。", "先在上方列表选择一个应用。"
		default:
			disable, restore, uninstall, audit = phoneDisableHint(selected), phoneRestoreHint(selected),
				phoneUninstallHint(selected), phoneAuditHint(selected)
		}
	}
	if a.tips != nil {
		_ = a.tips.Add(a.controls[idPhoneDisable], disable)
		_ = a.tips.Add(a.controls[idPhoneRestore], restore)
		_ = a.tips.Add(a.controls[idPhoneUninstall], uninstall)
		_ = a.tips.Add(a.controls[idPhoneAudit], audit)
	}
}

func phoneDisableHint(p phoneprivacy.Package) string {
	if p.CanDisable {
		return "停用所选应用（确认前会核对状态，之后可随时恢复）。"
	}
	switch {
	case !p.IdentityComplete:
		return "应用身份信息不完整，已锁定修改。"
	case p.ProtectedReason != "" && len(p.SharedPackages) > 1:
		return "此应用与其他应用共用系统身份，已锁定停用。"
	case p.ProtectedReason != "":
		return "为保护手机功能，已锁定停用。"
	case !p.Installed:
		return "应用已从当前用户卸载，无需停用。"
	default:
		return "当前应用不支持停用。"
	}
}

func phoneRestoreHint(p phoneprivacy.Package) string {
	if p.NeedsRecoveryReview {
		return "需要先核对恢复影响，再恢复应用。"
	}
	if p.CanRestore {
		return "恢复之前停用或卸载的应用（已清除的数据无法找回）。"
	}
	return "所选应用当前没有可恢复的状态。"
}

func phoneUninstallHint(p phoneprivacy.Package) string {
	if p.CanUninstall {
		return "从当前手机桌面卸载应用（系统预装保留出厂包，可恢复）。"
	}
	switch {
	case !p.IdentityComplete:
		return "应用身份信息不完整，已锁定修改。"
	case p.ProtectedReason != "" && len(p.SharedPackages) > 1:
		return "此应用与其他应用共用系统身份，已锁定卸载。"
	case p.ProtectedReason != "":
		return "为保护手机功能，已锁定卸载。"
	case !p.Installed:
		return "应用已从当前用户卸载。"
	case p.UpdatedSystem:
		return "系统分区可能只保留出厂版本，已锁定卸载。"
	case p.HasComponentOverrides:
		return "此用户有单独设置的组件，卸载后无法还原，已锁定卸载。"
	default:
		return "无法确认卸载后能否恢复，已锁定卸载。"
	}
}

func phoneAuditHint(p phoneprivacy.Package) string {
	if p.Installed {
		return "查看应用版本、权限和静态联网线索。"
	}
	return "应用未安装，无法读取详情。"
}

func (a *application) phoneCommand(id, event int) bool {
	if a.page == "phone-audit" && (id == idBack || id == 2) && event == 0 && !a.working {
		a.page = "phone"
		a.updatePhoneDetails()
		a.setNotice("")
		a.render()
		return true
	}
	if id < idPhonePrivacy || id > idPhoneAudit {
		return false
	}
	if a.working || a.closing {
		return true
	}
	if id == idPhonePrivacy && event == 0 {
		a.page = "phone"
		a.updatePhoneDetails()
		a.setNotice("")
		a.render()
		if a.phone.client == nil {
			a.refreshPhoneDevices("")
		}
		return true
	}
	if a.page != "phone" {
		return true
	}
	if id == idPhoneDevices && event == 1 {
		i, _, _ := sendMessage.Call(a.controls[idPhoneDevices], 0x147, 0, 0)
		a.phone.serial = ""
		if int32(i) > 0 && int(i) <= len(a.phone.devices) {
			a.phone.serial = a.phone.devices[int(i)-1].Serial
		}
		a.clearPhoneScan()
		setText(a.controls[idPhoneSearch], "")
		a.updatePhoneDetails()
		a.setNotice("")
		a.render()
		return true
	}
	if id == idPhoneSearch && event == 0x300 {
		a.filterPhonePackages()
		a.render()
		return true
	}
	if id == idPhoneSearch && (event == 0x100 || event == 0x200) {
		// EN_SETFOCUS / EN_KILLFOCUS repaint the frame without resetting text.
		invalidateRect.Call(a.hwnd, 0, 0)
		return true
	}
	if id == idPhonePackages && (event == 1 || event == 2) {
		a.phone.selected = ""
		if p, ok := a.phoneSelected(); ok {
			a.phone.selected = p.Name
		}
		a.updatePhoneDetails()
		a.render()
		return true
	}
	if event != 0 {
		return true
	}
	switch id {
	case idPhoneRefreshDevices:
		a.refreshPhoneDevices(a.phone.adbPath)
	case idPhoneScan:
		a.scanPhone()
	case idPhonePickADB:
		path, err := pickFile(a.hwnd, "选择已安装的 ADB", "Android 调试工具 (adb.exe)", "adb.exe")
		if err != nil {
			a.setNotice("无法打开文件选择器")
			a.render()
			return true
		}
		if path != "" {
			a.refreshPhoneDevices(path)
		}
	case idPhoneDisable:
		a.preparePhoneAction(phoneprivacy.Disable)
	case idPhoneRestore:
		action := phoneprivacy.RestoreAction
		if selected, ok := a.phoneSelected(); ok && selected.NeedsRecoveryReview {
			action = phoneprivacy.ReviewRestoreAction
		}
		a.preparePhoneAction(action)
	case idPhoneUninstall:
		a.preparePhoneAction(phoneprivacy.Uninstall)
	case idPhoneAudit:
		a.auditPhonePackage()
	}
	return true
}

func (a *application) clearPhoneScan() {
	a.phone.scan = nil
	a.phone.rows = nil
	a.phone.selected = ""
	a.phone.audit = nil
	if h := a.controls[idPhonePackages]; h != 0 {
		sendMessage.Call(h, 0x184, 0, 0)
	}
	if h := a.controls[idPhoneDetails]; h != 0 {
		a.updatePhoneDetails()
	}
}

func (a *application) replacePhoneDevices(devices []phoneprivacy.Device) {
	a.phone.devices = append([]phoneprivacy.Device(nil), devices...)
	a.phone.serial = ""
	a.clearPhoneScan()
	setText(a.controls[idPhoneSearch], "")
	h := a.controls[idPhoneDevices]
	sendMessage.Call(h, 0x14b, 0, 0)
	label := "选择 USB 手机"
	if len(devices) == 0 {
		label = "未发现在线 USB 手机"
	}
	sendMessage.Call(h, 0x143, 0, uintptr(unsafe.Pointer(utf(label))))
	for _, d := range devices {
		label := d.Model
		if label == "" {
			label = "Android 手机"
		}
		label += " · " + d.Serial
		sendMessage.Call(h, 0x143, 0, uintptr(unsafe.Pointer(utf(label))))
	}
	// Explicit user selection is required even when only one phone is present.
	sendMessage.Call(h, 0x14e, 0, 0)
}

func (a *application) refreshPhoneDevices(adbPath string) {
	a.replacePhoneDevices(nil)
	a.phone.client = nil
	factory := a.phone.makeClient
	if factory == nil {
		factory = makePhoneClient
	}
	var client phonePrivacyClient
	var devices []phoneprivacy.Device
	a.work("正在查找 USB 手机…", func() error {
		var err error
		client, err = factory(adbPath, a.phone.dataDir)
		if err != nil {
			return err
		}
		devices, err = client.Devices(a.ctx)
		return err
	}, func() {
		a.phone.client = client
		a.phone.adbPath = adbPath
		a.replacePhoneDevices(devices)
		if len(devices) == 0 {
			a.setNotice("连接并解锁手机，确认 USB 调试授权后刷新。")
		} else {
			a.toast(fmt.Sprintf("找到 %d 台手机，请选择要管理的设备", len(devices)))
		}
		a.focus(idPhoneDevices)
	})
}

func (a *application) scanPhone() {
	if a.phone.client == nil || a.phone.serial == "" {
		return
	}
	serial, client := a.phone.serial, a.phone.client
	a.clearPhoneScan()
	var scan phoneprivacy.Snapshot
	a.work("正在扫描手机…", func() error {
		var err error
		scan, err = client.Scan(a.ctx, serial)
		return err
	}, func() {
		if a.phone.serial != serial || scan.Serial != serial {
			a.setNotice("手机选择已改变，请重新扫描。")
			return
		}
		a.phone.scan = &scan
		a.filterPhonePackages()
		if len(scan.Warnings) > 0 {
			a.setNotice(strings.Join(scan.Warnings, "；"))
		} else {
			a.toast(fmt.Sprintf("已读取 %d 个应用", len(scan.Packages)))
		}
		a.focus(idPhonePackages)
	})
}

func (a *application) filterPhonePackages() {
	query := strings.ToLower(strings.TrimSpace(textOf(a.controls[idPhoneSearch], 256)))
	selected := a.phone.selected
	a.phone.rows = nil
	a.phone.titleCounts = make(map[string]int)
	h := a.controls[idPhonePackages]
	sendMessage.Call(h, 0x184, 0, 0)
	if a.phone.scan != nil {
		for _, p := range a.phone.scan.Packages {
			title := phoneDisplayName(p)
			a.phone.titleCounts[strings.ToLower(title)]++
			if query != "" && !strings.Contains(strings.ToLower(p.Name+" "+title), query) {
				continue
			}
			a.phone.rows = append(a.phone.rows, p)
		}
		sort.SliceStable(a.phone.rows, func(i, j int) bool {
			return len(a.phone.rows[i].Evidence) > 0 && len(a.phone.rows[j].Evidence) == 0
		})
		for i, p := range a.phone.rows {
			title, status, subtitle := a.phone.rowLabels(p)
			caption := strings.TrimSpace(strings.Join([]string{title, status, subtitle}, " "))
			sendMessage.Call(h, 0x180, 0, uintptr(unsafe.Pointer(utf(caption))))
			if p.Name == selected {
				sendMessage.Call(h, 0x186, uintptr(i), 0)
			}
		}
	}
	a.updatePhoneDetails()
}

func (a *application) phoneSelected() (phoneprivacy.Package, bool) {
	i, _, _ := sendMessage.Call(a.controls[idPhonePackages], 0x188, 0, 0)
	if int32(i) < 0 || int(i) >= len(a.phone.rows) {
		return phoneprivacy.Package{}, false
	}
	return a.phone.rows[int(i)], true
}

func (a *application) updatePhoneDetails() {
	p, ok := a.phoneSelected()
	if !ok {
		message := "只读取所选手机；停用、卸载和恢复均需再次确认。"
		if a.phone.scan != nil {
			message = "选择一个应用，查看移除或停用可能影响哪些功能。"
			if len(a.phone.rows) == 0 {
				message = "没有匹配的应用，请修改搜索词。"
			}
		}
		setText(a.controls[idPhoneDetails], message)
		return
	}
	kind := "用户应用"
	if p.System {
		kind = "系统预装"
	}
	state := "已启用"
	if !p.Installed {
		state = "已从当前用户卸载"
	} else if p.EnabledState > 1 {
		state = "已停用"
	}
	lines := []string{kind + " · " + state}
	if len(p.Evidence) == 0 {
		lines = append(lines, "未命中公开隐私记录；这不代表它不会联网或收集信息。")
	}
	for _, rule := range p.Evidence {
		if !slices.Contains(lines, rule.Impact.Zh) {
			lines = append(lines, rule.Impact.Zh)
		}
	}
	if p.CanRestore {
		lines = append(lines, "可按本机记录恢复应用状态。")
	} else if p.Installed && p.EnabledState > 1 && !p.NeedsRecoveryReview {
		lines = append(lines, "无可用恢复记录，请在手机系统中管理此停用状态。")
	}
	if p.ProtectedReason != "" {
		message := "为保护手机功能，已锁定停用和卸载。"
		if len(p.SharedPackages) > 1 {
			message = "此应用与其他应用共用系统身份，已锁定停用和卸载。"
		}
		lines = append(lines, message)
	}
	uninstallReason := ""
	if p.Installed && p.UpdatedSystem {
		uninstallReason = "系统分区可能只保留出厂版本，已锁定卸载。"
	} else if p.System && p.Installed && p.HasComponentOverrides {
		uninstallReason = "此用户有单独设置的组件，卸载后无法还原，已锁定卸载。"
	} else if p.Installed && !p.CanUninstall && p.ProtectedReason == "" {
		uninstallReason = "无法确认卸载后能否恢复，已锁定卸载。"
	}
	if uninstallReason != "" {
		if p.CanDisable {
			uninstallReason += "可改用停用。"
		}
		lines = append(lines, uninstallReason)
	}
	if p.RecoveryWarning != "" {
		lines = append(lines, "恢复核对："+p.RecoveryWarning)
	}
	if !p.IdentityComplete {
		lines = append(lines, "身份信息不完整，不能修改。")
	}
	setText(a.controls[idPhoneDetails], strings.Join(lines, "\r\n"))
}

func (a *application) auditPhonePackage() {
	p, ok := a.phoneSelected()
	if !ok || !p.Installed || a.phone.client == nil || a.phone.scan == nil || a.phone.scan.Serial != a.phone.serial {
		return
	}
	scan, client := *a.phone.scan, a.phone.client
	var audit phoneprivacy.Audit
	a.work("正在读取权限与静态端点…", func() error {
		var err error
		audit, err = client.Audit(a.ctx, scan, p.Name)
		return err
	}, func() {
		current, ok := a.phoneSelected()
		if a.page != "phone" || a.phone.serial != scan.Serial || !ok || current.Name != p.Name || audit.Package != p.Name {
			a.setNotice("手机或应用选择已改变，请重新扫描。")
			return
		}
		a.phone.audit = &audit
		a.page = "phone-audit"
		setText(a.controls[idPhoneDetails], phoneAuditText(current, audit))
		a.setNotice("")
		a.focus(idPhoneDetails)
	})
}

func phoneAuditText(p phoneprivacy.Package, audit phoneprivacy.Audit) string {
	lines := []string{audit.Package, fmt.Sprintf("UID %d", p.UID)}
	version := p.VersionName
	if version == "" {
		version = p.Version
	}
	if version != "" {
		lines = append(lines, "版本："+version)
	}
	if len(p.SharedPackages) > 1 {
		lines = append(lines, "共享 UID："+strings.Join(p.SharedPackages, "、"))
	}
	if p.CodePath != "" {
		lines = append(lines, "APK 路径："+p.CodePath)
	}
	if p.ProtectedReason != "" {
		lines = append(lines, p.ProtectedReason)
	}
	if p.SigningStatus != "" {
		lines = append(lines, p.SigningStatus)
	}
	lines = append(lines, "", "静态线索不代表发生过实际传输。", "")
	if audit.Summary != "" {
		lines = append(lines, audit.Summary, "")
	}
	if audit.Partial {
		lines = append(lines, "本次结果不完整；未发现端点不代表没有联网。")
	}
	for _, warning := range audit.Warnings {
		lines = append(lines, "提示："+warning)
	}
	appendGroup := func(title string, values []string, limit int) {
		lines = append(lines, "", title)
		if len(values) == 0 {
			lines = append(lines, "未取得证据")
			return
		}
		for _, value := range values[:min(len(values), limit)] {
			lines = append(lines, value)
		}
		if len(values) > limit {
			lines = append(lines, fmt.Sprintf("仅显示前 %d 项，共 %d 项。", limit, len(values)))
		}
	}
	appendGroup("权限线索", audit.Permissions, 64)
	appendGroup("APK 中的域名与端口", audit.Endpoints, 200)
	appendGroup("签名证书 SHA-256", audit.SignerSHA256, 8)
	text := strings.Join(lines, "\r\n")
	runes := []rune(text)
	if len(runes) > 30000 {
		text = string(runes[:30000]) + "\r\n显示内容已截断。"
	}
	return text
}

func (a *application) preparePhoneAction(action phoneprivacy.Action) {
	p, ok := a.phoneSelected()
	if !ok || a.phone.client == nil || a.phone.scan == nil || a.phone.scan.Serial != a.phone.serial {
		return
	}
	if !phoneActionAllowed(p, action) {
		return
	}
	scan, client := *a.phone.scan, a.phone.client
	var plan phoneprivacy.Plan
	a.work("正在核对应用状态…", func() error {
		var err error
		plan, err = client.Plan(a.ctx, scan, p.Name, action)
		return err
	}, func() {
		current, ok := a.phoneSelected()
		if a.page != "phone" || a.phone.serial != scan.Serial || !ok || current.Name != p.Name {
			a.setNotice("选择已改变，请重新扫描。")
			return
		}
		if plan.ID == "" || plan.Serial != scan.Serial || plan.User != scan.User || plan.Package != p.Name || plan.Action != action || strings.TrimSpace(plan.Summary) == "" {
			a.setNotice("预检身份不匹配，请重新扫描。")
			return
		}
		title := phoneActionTitle(action)
		confirm := a.phone.confirm
		if confirm == nil {
			confirm = func(title, summary string) bool {
				answer, _, _ := messageBox.Call(a.hwnd, uintptr(unsafe.Pointer(utf(summary))), uintptr(unsafe.Pointer(utf(title))), 0x124)
				return answer == 6
			}
		}
		if !confirm(title, plan.Summary) {
			a.toast("未更改手机")
			return
		}
		a.applyPhoneAction(client, plan, scan.Serial, p.Name, action)
	})
}

func (a *application) applyPhoneAction(client phonePrivacyClient, plan phoneprivacy.Plan, serial, pkg string, action phoneprivacy.Action) {
	var scan phoneprivacy.Snapshot
	var changed bool
	a.work(phoneActionProgress(action), func() error {
		if _, err := client.Apply(a.ctx, plan); err != nil {
			return err
		}
		changed = true
		var err error
		scan, err = client.Scan(a.ctx, serial)
		if err != nil {
			return errors.New("操作已完成，但无法刷新列表；请重新扫描核对。")
		}
		return nil
	}, func() {
		if !changed || scan.Serial != serial || a.phone.serial != serial {
			a.clearPhoneScan()
			a.setNotice("请重新扫描核对手机状态。")
			return
		}
		a.phone.scan = &scan
		a.phone.selected = pkg
		a.filterPhonePackages()
		a.toast(phoneActionResult(action))
	})
	// Old action eligibility must disappear before the asynchronous mutation.
	a.clearPhoneScan()
}

func phoneActionAllowed(p phoneprivacy.Package, action phoneprivacy.Action) bool {
	switch action {
	case phoneprivacy.Disable:
		return p.CanDisable
	case phoneprivacy.RestoreAction:
		return p.CanRestore
	case phoneprivacy.ReviewRestoreAction:
		return p.NeedsRecoveryReview
	case phoneprivacy.Uninstall:
		return p.CanUninstall
	}
	return false
}

func phoneActionTitle(action phoneprivacy.Action) string {
	switch action {
	case phoneprivacy.Disable:
		return "停用应用"
	case phoneprivacy.RestoreAction:
		return "恢复应用"
	case phoneprivacy.ReviewRestoreAction:
		return "核对恢复"
	case phoneprivacy.Uninstall:
		return "卸载应用"
	}
	return "应用操作"
}

func phoneActionProgress(action phoneprivacy.Action) string {
	switch action {
	case phoneprivacy.Disable:
		return "正在停用应用并核对结果…"
	case phoneprivacy.Uninstall:
		return "正在从当前用户卸载并核对结果…"
	default:
		return "正在恢复应用并核对结果…"
	}
}

func phoneActionResult(action phoneprivacy.Action) string {
	switch action {
	case phoneprivacy.Disable:
		return "已停用，可通过“恢复应用”撤销"
	case phoneprivacy.Uninstall:
		return "已从当前用户卸载"
	default:
		return "已恢复应用状态"
	}
}

func (a *application) phonePrimaryAction(focusID int) int {
	switch focusID {
	case idPhonePickADB, idPhoneRefreshDevices, idPhoneScan, idPhoneDisable, idPhoneRestore, idPhoneUninstall, idPhoneAudit:
		return focusID
	case idPhoneDevices:
		return idPhoneScan
	}
	// Search is live, and a selected row already shows its details. Enter in
	// either control must not change the phone or restart an expensive scan.
	return 0
}

func (a *application) paintPhone(dc uintptr) {
	x, w := int32(260), a.width-296
	f := a.phoneLayout()
	title := "手机应用清理"
	if a.page == "phone-audit" {
		title = "应用详情"
	}
	paintText(dc, title, rect{a.s(x), a.s(f.title), a.s(x + w), a.s(f.title + 42)}, a.titleFont, a.kumo.textStrong, 0x20|0x8000)
	if a.page != "phone-audit" && f.title+60 <= f.devices {
		paintText(dc, "用数据线连接手机，停用或卸载不需要的预装应用。", rect{a.s(x), a.s(f.title + 42), a.s(x + w), a.s(f.title + 62)}, a.smallFont, a.kumo.textSubtle, 0x20|0x8000)
	}
	details := a.phoneDetailsBounds()
	detailFrame := rect{a.s(details.left), a.s(details.top), a.s(details.right), a.s(details.bottom)}
	ringedBox(dc, detailFrame, a.kumo.line, a.kumo.base, a.s(8))
	if a.page == "phone-audit" {
		return
	}
	// A persistent label keeps search discoverable even when the system edit
	// control does not implement cue banners. The edit remains a native control.
	paintText(dc, "查找", rect{a.s(x), a.s(f.search), a.s(x + 42), a.s(f.search + 34)}, a.font, a.kumo.textSubtle, 0x4|0x20|0x8000)
	search := a.phoneSearchBounds()
	frame := rect{a.s(search.left), a.s(search.top), a.s(search.right), a.s(search.bottom)}
	ring, fill := a.kumo.line, a.kumo.control
	searchEnabled, _, _ := isWindowEnabled.Call(a.controls[idPhoneSearch])
	focus, _, _ := getFocus.Call()
	if searchEnabled == 0 {
		ring = a.kumo.hairline
		fill = a.kumo.recessed
	} else if focus == a.controls[idPhoneSearch] {
		ring = a.kumo.focusRing
	}
	ringedBox(dc, frame, ring, fill, a.s(8))
	if a.phone.scan != nil {
		label := fmt.Sprintf("共 %d 个应用", len(a.phone.scan.Packages))
		if len(a.phone.rows) != len(a.phone.scan.Packages) {
			label = fmt.Sprintf("筛选 %d / %d 个应用", len(a.phone.rows), len(a.phone.scan.Packages))
		}
		paintText(dc, label, rect{a.s(x + 190), a.s(f.title + 12), a.s(x + w), a.s(f.title + 38)}, a.smallFont, a.kumo.textSubtle, 0x2|0x20|0x8000)
	}
	if a.phone.scan == nil || len(a.phone.rows) == 0 {
		emptyBox := rect{a.s(x), a.s(f.list), a.s(x + w), a.s(f.list + f.listHeight)}
		ringedBox(dc, emptyBox, a.kumo.hairline, a.kumo.recessed, a.s(8))
		message := "第 1 步：请在上方下拉框选择要整理的手机。"
		if len(a.phone.devices) == 0 {
			message = "第 1 步：用数据线连好手机并允许 USB 调试，再点右上角「查找手机」。"
		} else if a.phone.serial != "" {
			message = "第 2 步：点击右上角「扫描应用」，读取手机上的应用列表。"
		}
		if a.phone.scan != nil && len(a.phone.rows) == 0 {
			message = "没有找到匹配的应用，试试换个关键词。"
		}
		if a.working {
			message = a.workingText
		}
		paintText(dc, message, rect{a.s(x + 20), a.s(f.list + 18), a.s(x + w - 20), a.s(f.list + f.listHeight - 10)}, a.font, a.kumo.textDefault, 0x10|0x8000)
	}
}

func (a *application) focusPhoneSearchAt(p point) bool {
	if a.page != "phone" {
		return false
	}
	b := a.phoneSearchBounds()
	if p.x < a.s(b.left) || p.x >= a.s(b.right) || p.y < a.s(b.top) || p.y >= a.s(b.bottom) {
		return false
	}
	if ok, _, _ := isWindowEnabled.Call(a.controls[idPhoneSearch]); ok != 0 {
		a.focus(idPhoneSearch)
	}
	return true
}

func phoneDisplayName(p phoneprivacy.Package) string {
	if p.Label != "" && p.Label != p.Name {
		return p.Label
	}
	if len(p.Evidence) > 0 {
		return p.Evidence[0].Title.Zh
	}
	return p.Name
}

func (s *phonePrivacyState) rowLabels(p phoneprivacy.Package) (title, status, subtitle string) {
	title = phoneDisplayName(p)
	if title != p.Name && s.titleCounts[strings.ToLower(title)] > 1 {
		subtitle = p.Name
	}
	status = "已启用"
	if p.ProtectedReason != "" {
		status = "系统保护"
	}
	if !p.Installed {
		status = "已卸载"
	} else if p.EnabledState > 1 {
		status = "已停用"
	}
	return title, status, subtitle
}

func (a *application) drawPhonePackage(d *drawItem) {
	if int(d.itemID) >= len(a.phone.rows) {
		return
	}
	title, status, subtitle := a.phone.rowLabels(a.phone.rows[d.itemID])
	box := d.bounds
	box.left += a.s(2)
	box.right -= a.s(2)
	box.top += a.s(3)
	box.bottom -= a.s(3)
	selected := d.state&1 != 0
	borderBrush := a.kumo.line
	fillBrush := a.kumo.base
	if selected {
		borderBrush = a.kumo.brand
		fillBrush = a.kumo.brandTint
	}
	ringedBox(d.dc, box, borderBrush, fillBrush, a.s(8))
	if selected {
		accent := rect{box.left + a.s(4), box.top + a.s(11), box.left + a.s(7), box.bottom - a.s(11)}
		rounded(d.dc, accent, a.kumo.brand, a.s(3))
	}
	box.left += a.s(14)
	box.right -= a.s(12)
	line := box
	if subtitle == "" {
		line.top = (box.top + box.bottom - a.s(24)) / 2
	} else {
		line.top += a.s(5)
	}
	line.bottom = line.top + a.s(24)
	line.right -= a.s(88)
	paintText(d.dc, title, line, a.strongFont, a.kumo.textStrong, 0x20|0x8000)
	tag := box
	tag.left = tag.right - a.s(84)
	tag.top = line.top
	tag.bottom = tag.top + a.s(24)
	statusColor := a.kumo.textSuccess
	if status == "系统保护" {
		statusColor = a.kumo.textWarning
	} else if status == "已停用" || status == "已卸载" {
		statusColor = a.kumo.textSubtle
	}
	paintText(d.dc, status, tag, a.smallFont, statusColor, 0x2|0x20|0x8000)
	if subtitle != "" {
		line = box
		line.top += a.s(29)
		line.bottom = box.bottom
		paintText(d.dc, subtitle, line, a.smallFont, a.kumo.textSubtle, 0x20|0x8000)
	}
	if d.state&0x10 != 0 {
		drawFocusRect.Call(d.dc, uintptr(unsafe.Pointer(&d.bounds)))
	}
}

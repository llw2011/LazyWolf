//go:build windows

package desktopui

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	legal "lazywolf"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
	"lazywolf/internal/ota"
	"lazywolf/internal/otawindows"
	"lazywolf/internal/version"
)

func TestHiddenDesktopOfflineLicenses(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		style := func(id int) uintptr {
			v, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[id], ^uintptr(15))
			return v
		}
		if style(idNavLicenses)&0x10000000 == 0 || !enabledNow(a.controls[idNavLicenses]) ||
			textOf(a.controls[idNavLicenses], 64) != "开源许可" || style(idLicenseText)&0x10000000 != 0 {
			return fmt.Errorf("missing license entry or exposed document before opening")
		}
		a.command(idNavLicenses, 0)
		const reader = 0x10000000 | 0x200000 | 0x800 | 0x4 // visible, vertical scroll, read-only, multiline
		if a.page != "licenses" || a.working || style(idLicenseText)&reader != reader {
			return fmt.Errorf("expected a local, read-only, scrollable license page")
		}
		h := a.controls[idLicenseText]
		for _, tc := range []struct {
			tab int
			doc string
		}{{idLicenseProject, legal.License}, {idLicenseThirdParty, legal.ThirdPartyNotices}, {idLicenseProject, legal.License}} {
			if tc.tab != a.licenseTab {
				a.command(tc.tab, 0)
			}
			lf := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
			if a.licenseTab != tc.tab || tc.doc == "" || lf(textOf(h, len(tc.doc)*2)) != lf(tc.doc) {
				return fmt.Errorf("missing or truncated license for tab %d", tc.tab)
			}
			sendMessage.Call(h, 0xb6, 0, 20)                // EM_LINESCROLL
			before, _, _ := sendMessage.Call(h, 0xce, 0, 0) // EM_GETFIRSTVISIBLELINE
			a.render()
			after, _, _ := sendMessage.Call(h, 0xce, 0, 0)
			if before == 0 || after != before {
				return fmt.Errorf("reading position changed on render, tab %d", tc.tab)
			}
		}
		a.command(2, 0) // Escape
		if a.page != "home" || style(idLicenseText)&0x10000000 != 0 || enabledNow(a.controls[idLicenseThirdParty]) {
			return fmt.Errorf("license controls survived back navigation")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHiddenDesktopUpdateEntryAndFeedback(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		label := func(id int) string { return textOf(a.controls[id], 64) }
		visible := func(id int) bool {
			style, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[id], ^uintptr(15))
			return style&0x10000000 != 0
		}
		if textOf(a.hwnd, 64) != "懒狼 LazyWolf" || desktopVersionLabel() != "LazyWolf  v"+version.Version || desktopAttribution != "懒狼 LazyWolf  ·  作者 龙  ·  © 2026 龙" {
			return fmt.Errorf("missing desktop identity or linked version")
		}
		if !visible(idUpdate) || !enabledNow(a.controls[idUpdate]) || label(idUpdate) != "检查更新" {
			return fmt.Errorf("first launch hides manual update entry")
		}
		a.command(idUpdate, 0)
		if a.page != "update" || label(idUpdate) != "检查更新" || !strings.Contains(a.updateDetail(), "官网") {
			return fmt.Errorf("missing standalone update action")
		}
		a.command(idUpdate, 0)
		if a.page != "update" {
			return fmt.Errorf("update redirected to enrollment")
		}
		a.command(idBack, 0)
		if a.page != "home" || visible(idCode) || visible(idSubmit) || !visible(idAdd) {
			return fmt.Errorf("update page did not return to home")
		}

		const id = "test-profile"
		a.startup = startupState{name: "home", read: func() (clientsvc.DesktopView, error) {
			return clientsvc.DesktopView{Profile: id, PID: 42, Phase: "已连接"}, nil
		}}
		a.startup.attached = id
		a.apply(desktop.Snapshot{Revision: 100})
		if !a.managed() || !visible(idUpdate) || label(idUpdate) != "检查更新" || !enabledNow(a.controls[idUpdate]) {
			return fmt.Errorf("managed client cannot check for updates")
		}
		a.command(idUpdate, 0)
		if a.page != "update" || a.updateHeadline() != "当前版本 "+version.Version {
			return fmt.Errorf("missing installed version")
		}
		a.update = updateState{status: otawindows.Status{Managed: true}, release: ota.Signed{Signature: "fixture", Manifest: ota.Manifest{Version: "1.2.3", Size: 16 << 20}}}
		a.render()
		const retiredVersionCommand = 124
		if label(idUpdateAction) != "下载并安装" || !enabledNow(a.controls[idUpdateAction]) || a.controls[retiredVersionCommand] != 0 {
			return fmt.Errorf("update should only offer installation")
		}
		a.command(retiredVersionCommand, 0)
		if a.working || a.page != "update" || label(idUpdateAction) != "下载并安装" {
			return fmt.Errorf("retired version command still handled")
		}
		if err := capture(a, "desktop-update-available"); err != nil {
			return err
		}
		a.working = true
		a.downloadProgress(37, 100)
		a.render()
		if label(idUpdateAction) != "下载中 37%" || enabledNow(a.controls[idUpdateAction]) || enabledNow(a.controls[idBack]) {
			return fmt.Errorf("download did not lock conflicting controls or expose progress")
		}
		if err := capture(a, "desktop-update-download"); err != nil {
			return err
		}
		a.workingText = "正在处理…"
		a.update = updateState{status: otawindows.Status{Managed: true, Pending: true}, installing: true}
		a.downloadProgress(90, 100)
		a.render()
		if label(idUpdateAction) != a.workingText || a.update.downloading || enabledNow(a.controls[idUpdateAction]) || enabledNow(a.controls[idBack]) {
			return fmt.Errorf("interrupted update must resolve without a user-selectable version")
		}
		a.working, a.workingText, a.update.installing = false, "", false
		a.render()
		if label(idUpdateAction) != "检查更新" || !enabledNow(a.controls[idUpdateAction]) || a.updateDetail() == "" {
			return fmt.Errorf("cancelled elevation should leave a normal update check")
		}
		a.update = updateState{done: true}
		a.render()
		a.command(idUpdateAction, 0)
		if label(idUpdateAction) != "已完成" || enabledNow(a.controls[idUpdateAction]) {
			return fmt.Errorf("completed update exposed another action")
		}
		a.command(idBack, 0)
		if !a.managed() || a.page != "home" || !visible(idUpdate) || label(idUpdate) != "检查更新" {
			return fmt.Errorf("return lost background connection")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDesktopUpdateUsesInstalledModeForAccessCheck(t *testing.T) {
	a := &application{page: "update"}
	a.snapshot.Selected = "ordinary"
	a.update.status.Managed = true
	a.update.release.Signature = "fixture"
	calls := 0
	check := func() error {
		calls++
		return fmt.Errorf("test location restricted")
	}
	a.update.checkLocation(check)
	if calls != 0 || a.updateLabel() != "下载并安装" {
		t.Fatal("selected profile hid a managed update")
	}
	a.update.status.Managed = false
	a.update.checkLocation(check)
	if calls != 1 || a.updateLabel() != "检查更新" || a.update.detail != "test location restricted" {
		t.Fatal("restricted standalone update remained installable")
	}
	a.update.checkLocation(check)
	if calls != 1 {
		t.Fatal("checked location with no release")
	}
}

func TestHiddenDesktopUpdateKeepsRollbackUntilRecheck(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.attachBackground("fixture")
		a.startup.read = func() (clientsvc.DesktopView, error) {
			return clientsvc.DesktopView{Profile: "fixture", PID: 42, Phase: "已连接"}, nil
		}
		a.apply(desktop.Snapshot{Revision: 100})
		a.command(idUpdate, 0)
		nav, button := a.controls[idUpdate], a.controls[idUpdateAction]
		a.update = updateState{
			status:  otawindows.Status{Managed: true},
			release: ota.Signed{Signature: "fixture", Manifest: ota.Manifest{Version: "1.2.3"}},
			profile: updateEnrollment{name: "original"},
		}
		a.working = true
		a.downloadProgress(100, 100)
		a.beginUpdateInstall()
		if a.update.downloading || textOf(button, 64) != "等待确认…" || !strings.Contains(a.updateDetail(), "Windows") {
			return fmt.Errorf("download completion implied Windows consent")
		}
		a.post(a.managedUpdateStarted)
		dispatchWindow(a.hwnd, wmUpdate, 0, 0)
		if textOf(button, 64) != "正在安装…" || !strings.Contains(a.updateDetail(), "重新连上") ||
			strings.Contains(a.updateDetail(), "Windows") || enabledNow(button) || enabledNow(a.controls[idBack]) {
			return fmt.Errorf("helper started without replacing the consent prompt")
		}
		dispatchWindow(a.hwnd, 0x10, 0, 0) // WM_CLOSE while the helper is running
		if a.closing || a.notice == "" {
			return fmt.Errorf("installation lost its result window")
		}
		a.working, a.workingText = false, ""
		a.installResult(otawindows.ErrResumeTimeout)
		a.managedUpdateStarted() // a late progress callback must not replace the result
		a.reloadBackground()
		headline, detail := a.updateHeadline(), a.updateDetail()
		if headline != "已恢复原版本 "+version.Version || !strings.Contains(detail, "连接") || strings.Contains(detail, "已恢复") ||
			a.notice != "" || a.update.installing || a.update.done || a.update.release != (ota.Signed{}) ||
			a.update.profile != (updateEnrollment{}) || !enabledNow(button) || textOf(button, 64) != "重新检查" {
			return fmt.Errorf("rollback was lost, duplicated or left the original offer actionable")
		}
		a.command(idBack, 0)
		if a.page != "home" || textOf(nav, 64) != "更新未完成" {
			return fmt.Errorf("home forgot the failed installation")
		}
		a.command(idUpdate, 0)
		if a.page != "update" || a.updateHeadline() != headline || a.updateDetail() != detail {
			return fmt.Errorf("returning to the page discarded the rollback")
		}
		a.command(idUpdateAction, 0)
		if a.updateHeadline() != "当前版本 "+version.Version || a.updateDetail() != "" || textOf(button, 64) != "检查更新" {
			return fmt.Errorf("an explicit recheck kept the previous failure")
		}
		a.working = true
		a.update = updateState{installing: true, status: otawindows.Status{Managed: true, Pending: true}}
		a.managedUpdateStarted()
		if textOf(button, 64) != "正在恢复…" || !strings.Contains(a.updateDetail(), "修复") || strings.Contains(a.updateDetail(), "Windows") {
			return fmt.Errorf("interrupted update kept waiting for consent after the helper started")
		}
		a.working, a.update.installing = false, false
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDesktopUpdateExplainsWhenNewVersionStarts(t *testing.T) {
	a := &application{page: "update"}
	a.update.release.Signature = "fixture"
	a.snapshot.Selected = "home"
	if got := a.updateDetail(); got != "安装后懒狼会自动重开，保留连接设置。" {
		t.Fatalf("idle client: %q", got)
	}
	// The connection may belong to a different profile from the update source.
	a.snapshot.Active = "office"
	if got := a.updateDetail(); got != "更新会保留当前连接。下次打开懒狼时使用新版。" {
		t.Fatalf("active client: %q", got)
	}
	a.update.status.Managed = true
	if got := a.updateDetail(); got != "请确认 Windows 提示，开机连接会短暂重连。" {
		t.Fatalf("managed client: %q", got)
	}
}

func TestHiddenDesktopUpdateKeepsActiveWindowUntilIdle(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		button, nav := a.controls[idUpdateAction], a.controls[idUpdate]
		visible := func() bool {
			style, _, _ := user.NewProc("GetWindowLongW").Call(button, ^uintptr(15))
			return style&0x10000000 != 0
		}
		active := desktop.Snapshot{Revision: 100, Selected: "home", Active: "home", State: desktop.StateConnected,
			Profiles: []desktop.ProfileSummary{{Name: "home"}, {Name: "office"}}}
		a.apply(active)
		a.page = "update"
		release := ota.Signed{Signature: "fixture", Manifest: ota.Manifest{Version: "1.2.3"}}
		a.update = updateState{release: release}
		a.finishUpdate()
		a.render()
		if a.updateHeadline() != "已安装 1.2.3" || !strings.Contains(a.updateDetail(), version.Version) ||
			!strings.Contains(a.updateDetail(), "断开") || visible() || enabledNow(button) || a.closing {
			return fmt.Errorf("active update was presented as running or allowed a restart")
		}
		a.command(idBack, 0)
		if textOf(nav, 64) != "新版待启用" || !enabledNow(nav) {
			return fmt.Errorf("home forgot the installed release")
		}
		// A refresh may briefly stop the old tunnel. Its intermediate
		// snapshot must not restart the desktop or discard the update.
		a.apply(desktop.Snapshot{Revision: 101, Busy: true, State: desktop.StateStopping})
		a.command(idUpdate, 0)
		if a.page != "home" || enabledNow(nav) || a.working || a.closing {
			return fmt.Errorf("update was actionable while refreshing")
		}
		active.Revision = 102
		a.apply(active)
		a.apply(desktop.Snapshot{Revision: 101, State: desktop.StateIdle})
		a.command(idUpdate, 0)
		if a.page != "update" || visible() || enabledNow(button) || !a.update.done || a.update.release != release {
			return fmt.Errorf("rechecking an active update lost the committed release")
		}
		a.command(idBack, 0)
		a.disconnecting = true
		idle := desktop.Snapshot{Revision: 103, Selected: "office", Profiles: active.Profiles, State: desktop.StateIdle}
		a.apply(idle)
		if enabledNow(nav) {
			return fmt.Errorf("restart allowed before disconnect completed")
		}
		a.disconnecting = false
		a.apply(idle)
		a.command(idUpdate, 0)
		a.apply(active) // late notification from the previous connection
		if !visible() || !enabledNow(button) || textOf(button, 64) != "重新打开" || a.update.release != release ||
			strings.Contains(a.updateDetail(), "断开") || a.snapshot.Selected != "office" {
			return fmt.Errorf("restart not available after disconnect and profile change")
		}
		active.Revision = 104
		a.apply(active)
		if visible() || enabledNow(button) {
			return fmt.Errorf("a new connection left restart enabled")
		}
		a.apply(desktop.Snapshot{Revision: 105, State: desktop.StateIdle})
		if !visible() || !enabledNow(button) || textOf(button, 64) != "重新打开" {
			return fmt.Errorf("removing the last profile lost the installed release")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestProfileLockIsNotAConnectionStatus(t *testing.T) {
	p := desktop.ProfileSummary{Name: "home", InUse: true}
	a := application{kumo: kumoPalette{textSubtle: 1, textSuccess: 2}}
	a.snapshot.State = desktop.StateConnected
	a.snapshot.Selected, a.snapshot.Active = "work", "work"
	if text, color := a.profileSubtitle(p); text != "使用中" || color != a.kumo.textSubtle {
		t.Fatalf("an unrelated lock claimed a connected tunnel: %q", text)
	}
	a.snapshot.Selected, a.snapshot.Active = p.Name, p.Name
	for _, state := range []string{desktop.StateConnecting, desktop.StateReconnecting, desktop.StateOffline, desktop.StateStopping, desktop.StateConnected} {
		a.snapshot.State = state
		text, color := a.profileSubtitle(p)
		if text != stateText(state) || (color == a.kumo.textSuccess) != (state == desktop.StateConnected) {
			t.Fatalf("profile and current connection disagree for %q: %q", state, text)
		}
	}
	a.snapshot.Active, a.startup.name = "", p.Name
	if text, color := a.profileSubtitle(p); text != "已连接 · 后台运行" || color != a.kumo.textSuccess {
		t.Fatalf("managed connection status lost: %q", text)
	}
}

// This creates a hidden window with synthetic snapshots. No tunnel, browser,
// shell command or existing profile is opened, even when captures are enabled.
func TestHiddenWindowLayoutAndNavigation(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		dc, _, _ := createCompatibleDC.Call(0)
		oldFont, _, _ := selectObject.Call(dc, a.font)
		var face [128]uint16
		gdi.NewProc("GetTextFaceW").Call(dc, uintptr(len(face)), uintptr(unsafe.Pointer(&face[0])))
		selectObject.Call(dc, oldFont)
		deleteDC.Call(dc)
		if actual := windows.UTF16ToString(face[:]); actual != a.fontFace {
			return fmt.Errorf("requested UI font %q was substituted with %q", a.fontFace, actual)
		}
		if a.snapshot.Active != "" || len(a.snapshot.Profiles) != 0 {
			return fmt.Errorf("new client must be idle")
		}
		work, ok := windowWorkArea(a.hwnd)
		if !ok {
			return fmt.Errorf("window work area unavailable")
		}
		var initial rect
		user.NewProc("GetWindowRect").Call(a.hwnd, uintptr(unsafe.Pointer(&initial)))
		if initial.left < work.left || initial.top < work.top || initial.right > work.right || initial.bottom > work.bottom {
			return fmt.Errorf("initial window is outside its work area: %+v %+v", initial, work)
		}
		origDark := a.dark
		a.dark = false
		a.graphics()
		a.syncChildThemes()
		if err := capture(a, "desktop-empty"); err != nil {
			return err
		}
		a.dark = true
		a.graphics()
		a.syncChildThemes()
		if a.kumo.canvas == 0 || a.kumo.elevated == 0 || a.kumo.base == 0 || a.kumo.brand == 0 {
			return fmt.Errorf("dark kumo palette failed to allocate GDI brushes")
		}
		if err := capture(a, "desktop-empty-dark"); err != nil {
			return err
		}
		a.dark = false
		a.graphics()
		a.syncChildThemes()
		_ = origDark
		a.command(idAdd, 0)
		if a.page != "add" {
			return fmt.Errorf("add navigation")
		}
		setText(a.controls[idCode], "not a connection code")
		if err := capture(a, "desktop-add"); err != nil {
			return err
		}
		a.goHome()
		if textOf(a.controls[idCode], 100) != "" {
			return fmt.Errorf("cancel retains connection code")
		}
		a.apply(desktop.Snapshot{Revision: 100, Selected: "home", Active: "home", State: desktop.StateConnected, Profiles: []desktop.ProfileSummary{{Name: "home"}, {Name: "home-2"}}, Services: []desktop.Service{
			{ID: "web", Name: "Demo App", Kind: "http", Protocol: "tcp", LocalAddress: "127.0.0.1:49201"},
			{ID: "rdp", Name: "工作电脑", Kind: "rdp", Protocol: "tcp", LocalAddress: "127.0.0.1:49202"},
			{ID: "ssh", Name: "文件与终端", Kind: "ssh", Protocol: "tcp", LocalAddress: "127.0.0.1:49203"},
		}})
		if err := capture(a, "desktop-connected"); err != nil {
			return err
		}
		a.dark = true
		a.graphics()
		a.syncChildThemes()
		if err := capture(a, "desktop-connected-dark"); err != nil {
			return err
		}
		a.dark = false
		a.graphics()
		a.syncChildThemes()
		// SSH starts with the system identity. Choosing a file only stores its
		// path for this page; tests never open a picker or launch a terminal.
		sendMessage.Call(a.controls[idServices], 0x186, 2, 0)
		a.command(idOpen, 0)
		if a.page != "launch" || a.customIdentity() || a.identityFile != "" {
			return fmt.Errorf("SSH did not begin with the system identity")
		}
		if enabledNow(a.controls[idLaunch]) {
			return fmt.Errorf("SSH accepted an empty username")
		}
		setText(a.controls[idUsername], "test-user")
		if !enabledNow(a.controls[idLaunch]) {
			return fmt.Errorf("system SSH identity should need only a username")
		}
		if err := capture(a, "desktop-ssh-default"); err != nil {
			return err
		}
		sendMessage.Call(a.controls[idAuth], 0x14e, 1, 0)
		a.command(idAuth, 1)
		if enabledNow(a.controls[idLaunch]) {
			return fmt.Errorf("explicit SSH identity accepted an empty path")
		}
		a.identityFile = `C:\Synthetic Test\id_ed25519`
		setText(a.controls[idIdentity], a.identityFile)
		a.render()
		if !enabledNow(a.controls[idLaunch]) {
			return fmt.Errorf("SSH identity selection did not enable launch")
		}
		if err := capture(a, "desktop-ssh-identity"); err != nil {
			return err
		}
		updated := a.snapshot
		updated.Revision++
		a.apply(updated)
		if textOf(a.controls[idUsername], 64) != "test-user" || a.identityFile != `C:\Synthetic Test\id_ed25519` {
			return fmt.Errorf("a status event discarded SSH input")
		}
		// Exercise the actual client bounds after a work-area clamp instead
		// of assuming every monitor has room for a 660-DIP test canvas.
		for _, compact := range []struct{ dpi, width, height int32 }{{144, 1366, 728}, {192, 1920, 1040}, {96, 800, 480}} {
			a.dpi = compact.dpi
			a.graphics()
			setWindowPos.Call(a.hwnd, 0, 0, 0, signed(compact.width), signed(compact.height), 0x16|0x400)
			a.layout()
			for _, kind := range []string{"ssh", "tcp"} {
				a.launchService.Kind = kind
				a.render()
				var bounds rect
				var origin point
				getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&bounds)))
				user.NewProc("ClientToScreen").Call(a.hwnd, uintptr(unsafe.Pointer(&origin)))
				for _, id := range []int{idUsername, idAuth, idIdentity, idPickIdentity, idLaunch} {
					var control rect
					user.NewProc("GetWindowRect").Call(a.controls[id], uintptr(unsafe.Pointer(&control)))
					if control.top < origin.y || control.bottom > origin.y+bounds.bottom-a.s(44) || control.right > origin.x+bounds.right || control.left < origin.x {
						return fmt.Errorf("SSH control %d is outside %dx%d @ %d DPI: %+v", id, compact.width, compact.height, compact.dpi, control)
					}
				}
			}
		}
		a.launchService.Kind = "ssh"
		if err := capture(a, "desktop-ssh-compact"); err != nil {
			return err
		}
		a.dpi = 96
		a.graphics()
		setWindowPos.Call(a.hwnd, 0, 0, 0, 960, 700, 0x16|0x400)
		a.layout()
		sendMessage.Call(a.controls[idKind], 0x14e, 0, 0)
		a.command(idKind, 1)
		if a.identityFile != "" || a.customIdentity() {
			return fmt.Errorf("switching away from SSH retained an identity")
		}
		sendMessage.Call(a.controls[idKind], 0x14e, 3, 0)
		a.command(idKind, 1)
		if a.customIdentity() {
			return fmt.Errorf("returning to SSH selected a stale identity")
		}
		revoked := updated
		revoked.Revision++
		revoked.Services = revoked.Services[:2]
		a.apply(revoked)
		if a.page != "home" || a.launchService.ID != "" || a.notice == "" {
			return fmt.Errorf("revoked SSH action stayed open or did not explain withdrawal")
		}
		if a.identityFile != "" || textOf(a.controls[idIdentity], 32767) != "" || a.customIdentity() || textOf(a.controls[idUsername], 64) != "" {
			return fmt.Errorf("leaving SSH retained page authentication fields")
		}
		updated.Revision = revoked.Revision + 1
		a.apply(updated)
		// Disabled state is enforced even for dialog commands, not only clicks.
		a.working = true
		a.render()
		a.command(idOpen, 0)
		if a.page != "home" {
			return fmt.Errorf("busy action opened a service")
		}
		a.working = false
		a.disconnecting = true
		a.render()
		if enabledNow(a.controls[idConnect]) {
			return fmt.Errorf("disconnect allowed a duplicate request")
		}
		a.disconnecting = false
		a.render()
		a.toast(addressCopied)
		if a.notice != addressCopied {
			return fmt.Errorf("toast did not stay visible")
		}
		a.setNotice("请选择可用的本机私钥文件")
		if a.notice != "请选择可用的本机私钥文件" {
			return fmt.Errorf("a newer notice was not kept")
		}
		a.toast("设置已保存")
		if a.notice != "设置已保存" {
			return fmt.Errorf("toast replaced the notice")
		}
		// Selection follows a stable service ID when a fresh catalog reorders it.
		sendMessage.Call(a.controls[idServices], 0x186, 1, 0)
		next := a.snapshot
		next.Revision++
		next.Services = []desktop.Service{next.Services[1], next.Services[2], next.Services[0]}
		a.apply(next)
		if a.selectedServiceID() != "rdp" {
			return fmt.Errorf("catalog reorder selected another service")
		}
		a.page = "advanced"
		a.render()
		if err := capture(a, "desktop-advanced"); err != nil {
			return err
		}
		selected := a.snapshot.Selected
		sendMessage.Call(a.controls[idProfiles], 0x186, 1, 0)
		a.command(idProfiles, 1)
		if a.snapshot.Selected != selected || a.working {
			return fmt.Errorf("editing changed the profile destination")
		}
		a.page = "home"
		a.render()
		// Native controls return -1 for no selection; it must not index a slice.
		sendMessage.Call(a.controls[idProfiles], 0x186, ^uintptr(0), 0)
		a.command(idProfiles, 1)
		sendMessage.Call(a.controls[idKind], 0x14e, ^uintptr(0), 0)
		if a.launchKind() != "" {
			return fmt.Errorf("missing launch mode")
		}
		getRect := user.NewProc("GetWindowRect")
		for _, dpi := range []int32{96, 144, 192} {
			a.dpi = dpi
			a.graphics()
			// Exercise synthetic DPI layouts at a fixed logical size, even
			// when that hidden canvas is larger than the physical monitor.
			// Initial fitting and work-area minima are checked separately.
			setWindowPos.Call(a.hwnd, 0, 0, 0, signed(a.s(900)), signed(a.s(660)), 0x16|0x400) // SWP_NOSENDCHANGING
			a.layout()
			var list, actions rect
			getRect.Call(a.controls[idServices], uintptr(unsafe.Pointer(&list)))
			getRect.Call(a.controls[idOpen], uintptr(unsafe.Pointer(&actions)))
			if list.bottom > actions.top || list.right-list.left < a.s(400) || list.bottom-list.top < a.s(160) {
				return fmt.Errorf("service layout overlaps at %d DPI: %+v %+v", dpi, list, actions)
			}
		}
		if err := capture(a, "desktop-connected-200"); err != nil {
			return err
		}
		a.apply(desktop.Snapshot{Revision: a.snapshot.Revision + 1, Selected: "home", State: desktop.StateIdle, Profiles: []desktop.ProfileSummary{{Name: "home"}}})
		if len(a.snapshot.Services) != 0 {
			return fmt.Errorf("disconnected service actions retained")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func enabledNow(h uintptr) bool {
	v, _, _ := isWindowEnabled.Call(h)
	return v != 0
}

func TestHiddenHomeFitsCompactWorkAreas(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		getRect := user.NewProc("GetWindowRect")
		controlRect := func(id int) rect {
			var r rect
			getRect.Call(a.controls[id], uintptr(unsafe.Pointer(&r)))
			return r
		}
		for index, size := range []struct{ dpi, width, height int32 }{
			{96, 800, 480}, {120, 800, 480}, {144, 1366, 728},
			{192, 1280, 720}, {192, 1920, 1040},
		} {
			a.dpi = size.dpi
			a.graphics()
			setWindowPos.Call(a.hwnd, 0, 0, 0, signed(size.width), signed(size.height), 0x16|0x400)
			a.apply(desktop.Snapshot{Revision: uint64(200 + index*2), Selected: "home", Active: "home", State: desktop.StateConnected,
				Profiles: []desktop.ProfileSummary{{Name: "home"}, {Name: "home-2"}},
				Services: []desktop.Service{{ID: "web", Name: "家庭网页", Kind: "http", Protocol: "tcp", LocalAddress: "127.0.0.1:49201"}},
			})
			var bounds rect
			var origin point
			getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&bounds)))
			user.NewProc("ClientToScreen").Call(a.hwnd, uintptr(unsafe.Pointer(&origin)))
			checkControls := func(ids []int) error {
				for _, id := range ids {
					r := controlRect(id)
					if r.left < origin.x || r.right > origin.x+bounds.right || r.top < origin.y || r.bottom > origin.y+bounds.bottom-a.s(12) {
						return fmt.Errorf("control %d outside compact home %dx%d @ %d DPI: %+v", id, size.width, size.height, size.dpi, r)
					}
					if r.right-r.left < a.s(72) || r.bottom-r.top < a.s(30) {
						return fmt.Errorf("control %d too small to operate at %d DPI: %+v", id, size.dpi, r)
					}
				}
				return nil
			}
			if err := checkControls([]int{idConnect, idAdvanced, idOpen, idCopy, idRefresh, idNavHome, idShare, idUpdate, idNavLicenses, idPhonePrivacy, idAdd}); err != nil {
				return err
			}
			if controlRect(idConnect).right >= controlRect(idAdvanced).left {
				return fmt.Errorf("connection actions overlap at %d DPI", size.dpi)
			}
			if controlRect(idAdd).right > origin.x+a.s(224) || controlRect(idNavLicenses).right > origin.x+a.s(224) ||
				controlRect(idUpdate).right >= controlRect(idNavLicenses).left ||
				controlRect(idAdd).bottom > origin.y+bounds.bottom {
				return fmt.Errorf("sidebar navigation escapes its column at %d DPI", size.dpi)
			}
			a.command(idNavLicenses, 0)
			if err := checkControls([]int{idBack, idLicenseProject, idLicenseThirdParty, idLicenseText}); err != nil {
				return err
			}
			if controlRect(idLicenseProject).right >= controlRect(idLicenseThirdParty).left ||
				controlRect(idLicenseThirdParty).bottom >= controlRect(idLicenseText).top {
				return fmt.Errorf("license controls overlap at %d DPI", size.dpi)
			}
			a.page = "purpose"
			a.purpose.ready, a.purpose.state.Purpose, a.purpose.state.CanOffice = true, "legacy", true
			a.render()
			if err := checkControls([]int{idBack, idPurposeRead, idPurposeHome, idPurposeOffice}); err != nil {
				return err
			}
			if controlRect(idPurposeHome).right >= controlRect(idPurposeOffice).left ||
				controlRect(idPurposeOffice).bottom > origin.y+bounds.bottom-a.s(42) {
				return fmt.Errorf("purpose choices overlap each other or status at %d DPI", size.dpi)
			}
			a.page = "update"
			a.update = updateState{release: ota.Signed{Signature: "fixture", Manifest: ota.Manifest{Version: "1.2.3", Size: 8 << 20}}}
			a.render()
			if err := checkControls([]int{idBack, idUpdateAction}); err != nil {
				return err
			}
			if !enabledNow(a.controls[idUpdateAction]) || textOf(a.controls[idUpdateAction], 64) != "下载并安装" {
				return fmt.Errorf("install action unavailable at %d DPI", size.dpi)
			}
			a.working = true
			for _, percent := range []int32{0, 1, 37, 100} {
				a.downloadProgress(int64(percent)*4, 400)
				track, fill := a.updateBar()
				if !a.update.downloading || a.update.percent != percent || textOf(a.controls[idUpdateAction], 64) != fmt.Sprintf("下载中 %d%%", percent) ||
					track.top+origin.y <= controlRect(idUpdateAction).bottom || track.bottom > bounds.bottom-a.s(42) || track.right <= track.left ||
					fill.left != track.left || fill.right-fill.left != (track.right-track.left)*percent/100 {
					return fmt.Errorf("download progress obscured or incorrect at %d DPI, %d%%", size.dpi, percent)
				}
			}
			a.working, a.workingText = false, ""
			a.page, a.update.done = "home", true
			a.render()
			if textOf(a.controls[idUpdate], 64) != "新版待启用" || controlRect(idUpdate).right > origin.x+a.s(224) {
				return fmt.Errorf("pending update lost its sidebar entry at %d DPI", size.dpi)
			}
			a.update = updateState{}
			removeStyle, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[idRemove], ^uintptr(15))
			if removeStyle&0x10000000 != 0 {
				return fmt.Errorf("destructive remove button exposed on main home screen")
			}
			a.page = "settings"
			a.render()
			if err := checkControls([]int{idBack, idStartup, idPurpose, idManual, idImport, idRemove}); err != nil {
				return err
			}
			if controlRect(idStartup).bottom >= controlRect(idPurpose).top || controlRect(idPurpose).bottom >= controlRect(idManual).top || controlRect(idImport).bottom >= controlRect(idRemove).top {
				return fmt.Errorf("connection settings overlap at %d DPI", size.dpi)
			}
			a.page = "advanced"
			a.render()
			if err := checkControls([]int{idBack, idForwards, idSave}); err != nil {
				return err
			}
			if controlRect(idForwards).bottom >= controlRect(idSave).top {
				return fmt.Errorf("manual forwarding overlaps save at %d DPI", size.dpi)
			}
			a.page = "home"
			a.render()
			list, actions := controlRect(idServices), controlRect(idOpen)
			rowHeight, _, _ := sendMessage.Call(a.controls[idServices], 0x1a1, 0, 0)
			if list.bottom+a.s(8) > actions.top || list.bottom-list.top < int32(rowHeight) {
				return fmt.Errorf("service list hides a row or overlaps actions at %d DPI: %+v %+v row=%d", size.dpi, list, actions, rowHeight)
			}
			if actions.bottom+a.s(4) > origin.y+bounds.bottom-a.s(42) {
				return fmt.Errorf("service actions overlap status/toast at %d DPI: %+v", size.dpi, actions)
			}
			profiles, phone := controlRect(idProfiles), controlRect(idPhonePrivacy)
			profileRow, _, _ := sendMessage.Call(a.controls[idProfiles], 0x1a1, 0, 0)
			if profiles.bottom+a.s(8) > phone.top || profiles.bottom-profiles.top < int32(profileRow) {
				return fmt.Errorf("connection list overlaps navigation at %d DPI: %+v %+v", size.dpi, profiles, phone)
			}
			if !enabledNow(a.controls[idOpen]) || a.primaryAction(idServices) != idOpen {
				return fmt.Errorf("compact layout lost mouse/keyboard service action")
			}
			if size.dpi == 192 && size.height == 720 {
				a.toast(addressCopied)
				if err := capture(a, "desktop-home-compact-200"); err != nil {
					return err
				}
				a.setNotice("")
			}
			a.apply(desktop.Snapshot{Revision: uint64(201 + index*2), State: desktop.StateIdle})
			if err := checkControls([]int{idAdd, idCreateNetwork, idLocalRoles, idPhonePrivacy, idUpdate}); err != nil {
				return err
			}
			if controlRect(idAdd).bottom >= controlRect(idCreateNetwork).top || controlRect(idShare).bottom >= controlRect(idPhonePrivacy).top || controlRect(idPhonePrivacy).bottom >= controlRect(idUpdate).top {
				return fmt.Errorf("first use navigation overlaps at %d DPI", size.dpi)
			}
			if enabledNow(a.controls[idCode]) || a.primaryAction(0) != idAdd {
				return fmt.Errorf("compact first use exposed invitation at %d DPI", size.dpi)
			}
			if size.dpi == 192 && size.height == 720 {
				if err := capture(a, "desktop-empty-compact-200"); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnterUsesCurrentServiceAndPageAction(t *testing.T) {
	a := application{page: "home", snapshot: desktop.Snapshot{Selected: "home"}}
	for _, tc := range []struct {
		page        string
		focus, want int
	}{
		{"home", idProfiles, idConnect}, {"home", idServices, idOpen}, {"home", idCopy, idCopy},
		{"home", idUpdate, idUpdate}, {"update", idUpdate, idUpdateAction}, {"update", idUpdateAction, idUpdateAction}, {"update", idBack, idBack},
		{"home", idNavLicenses, idNavLicenses}, {"licenses", idLicenseText, 0}, {"licenses", idLicenseThirdParty, idLicenseThirdParty},
		{"settings", idPurpose, idPurpose}, {"home", idShare, idShare}, {"share", idHostAction, idHostAction}, {"purpose", idPurposeCancel, idPurposeCancel}, {"purpose", 0, idPurposeRead},
		{"add", idCode, idSubmit}, {"add", idBack, idBack}, {"advanced", idForwards, idSave}, {"home", idStartup, idStartup},
		{"launch", idUsername, idLaunch}, {"launch", idPickIdentity, idPickIdentity},
		{"roles", idOpenRelay, idOpenRelay},
	} {
		a.page = tc.page
		if got := a.primaryAction(tc.focus); got != tc.want {
			t.Fatalf("%s Enter from %d = %d, want %d", tc.page, tc.focus, got, tc.want)
		}
	}
	a.page = "home"
	a.snapshot.Selected = ""
	if a.primaryAction(0) != 0 {
		t.Fatal("Enter while checking roles should wait for an explicit choice")
	}
	a.page = "settings"
	if a.primaryAction(idImport) != idImport {
		t.Fatal("settings Enter over import should preserve that action")
	}
}

type bitmapInfo struct {
	size                   uint32
	width, height          int32
	planes, bitCount       uint16
	compression, sizeImage uint32
	xPels, yPels           int32
	used, important        uint32
}

func capture(a *application, name string) error {
	dir := os.Getenv("LAZYWOLF_UI_CAPTURE_DIR")
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	var bounds rect
	getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&bounds)))
	w, h := int(bounds.right), int(bounds.bottom)
	dc, _, _ := gdi.NewProc("CreateCompatibleDC").Call(0)
	if dc == 0 {
		return fmt.Errorf("capture DC")
	}
	defer gdi.NewProc("DeleteDC").Call(dc)
	info := bitmapInfo{size: 40, width: int32(w), height: -int32(h), planes: 1, bitCount: 32}
	var pixels unsafe.Pointer
	bitmap, _, _ := gdi.NewProc("CreateDIBSection").Call(dc, uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bitmap == 0 {
		return fmt.Errorf("capture bitmap")
	}
	defer deleteObject.Call(bitmap)
	previous, _, _ := selectObject.Call(dc, bitmap)
	defer selectObject.Call(dc, previous)
	// Render the real native controls into a client-coordinate canvas. A hidden
	// top-level PrintWindow cannot reliably capture DWM's backing surface.
	a.paintContents(dc)
	var origin point
	user.NewProc("ClientToScreen").Call(a.hwnd, uintptr(unsafe.Pointer(&origin)))
	for _, child := range a.controls {
		style, _, _ := user.NewProc("GetWindowLongW").Call(child, ^uintptr(15))
		if style&0x10000000 == 0 {
			continue
		}
		var r rect
		user.NewProc("GetWindowRect").Call(child, uintptr(unsafe.Pointer(&r)))
		var old point
		saved, _, _ := gdi.NewProc("SaveDC").Call(dc)
		gdi.NewProc("IntersectClipRect").Call(dc, signed(r.left-origin.x), signed(r.top-origin.y), signed(r.right-origin.x), signed(r.bottom-origin.y))
		gdi.NewProc("SetViewportOrgEx").Call(dc, signed(r.left-origin.x), signed(r.top-origin.y), uintptr(unsafe.Pointer(&old)))
		sendMessage.Call(child, 0x317, dc, 0x2|0x4|0x8|0x10)
		gdi.NewProc("RestoreDC").Call(dc, saved)
	}
	gdi.NewProc("GdiFlush").Call()
	source := unsafe.Slice((*byte)(pixels), w*h*4)
	out := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < len(source); i += 4 {
		out.Pix[i] = source[i+2]
		out.Pix[i+1] = source[i+1]
		out.Pix[i+2] = source[i]
		out.Pix[i+3] = 255
	}
	f, err := os.Create(filepath.Join(dir, name+".png"))
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, out)
}

func TestInvitePasteHintCopy(t *testing.T) {
	if invitePasteHint != "在另一台电脑的「懒狼管理」复制邀请，粘贴到这里。" {
		t.Fatalf("join hint: %q", invitePasteHint)
	}
}

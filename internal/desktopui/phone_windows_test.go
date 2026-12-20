//go:build windows

package desktopui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unsafe"

	"lazywolf/internal/phoneprivacy"
	"lazywolf/internal/privacycatalog"

	"golang.org/x/sys/windows"
)

type fakePhonePrivacy struct {
	snapshot              phoneprivacy.Snapshot
	scans, plans, applies int
	planError             error
	scanError             error
	lastAction            phoneprivacy.Action
}

func TestPhoneRowLabelsDescribeAppAndUsableState(t *testing.T) {
	p := phoneprivacy.Package{Name: "com.mobiletools.systemhelper", Label: "系统助手", Installed: true, Evidence: privacycatalog.Match("com.mobiletools.systemhelper")}
	s := phonePrivacyState{titleCounts: map[string]int{"系统助手": 1}}
	title, status, subtitle := s.rowLabels(p)
	if title != p.Label || status != "已启用" || subtitle != "" {
		t.Fatalf("unexpected installed app row: %q %q %q", title, status, subtitle)
	}
	s.titleCounts[p.Label]++
	_, _, subtitle = s.rowLabels(p)
	if subtitle != p.Name {
		t.Fatal("same-label packages need a distinguishing ID")
	}
	p.Label, p.ProtectedReason = "", "系统保护"
	s.titleCounts = nil
	title, status, subtitle = s.rowLabels(p)
	if title != p.Evidence[0].Title.Zh || status != "系统保护" || subtitle != "" {
		t.Fatalf("unexpected protected app row: %q %q %q", title, status, subtitle)
	}
	p.Evidence = nil
	title, _, subtitle = s.rowLabels(p)
	if title != p.Name || subtitle != "" {
		t.Fatalf("unexpected unnamed app row: %q %q", title, subtitle)
	}
}

func TestHiddenPhoneSearchRetainsSameNameDisambiguation(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.page = "phone"
		a.phone.scan = &phoneprivacy.Snapshot{Packages: []phoneprivacy.Package{
			{Name: "com.example.one", Label: "更新服务", Installed: true},
			{Name: "com.example.two", Label: "更新服务", Installed: true},
			{Name: "com.example.three", Label: "音乐", Installed: true},
		}}
		a.filterPhonePackages()
		a.phone.selected = "com.example.two"
		setText(a.controls[idPhoneSearch], "example.two")
		a.filterPhonePackages()
		if len(a.phone.rows) != 1 {
			return errors.New("cannot search by a package ID")
		}
		p, ok := a.phoneSelected()
		if !ok || p.Name != "com.example.two" {
			return errors.New("selected package changed during search")
		}
		title, _, subtitle := a.phone.rowLabels(p)
		if title != "更新服务" || subtitle != p.Name {
			return errors.New("search hid the ID needed to distinguish same-name packages")
		}
		setText(a.controls[idPhoneSearch], "音乐")
		a.filterPhonePackages()
		if len(a.phone.rows) != 1 {
			return errors.New("cannot search by a readable name")
		}
		_, _, subtitle = a.phone.rowLabels(a.phone.rows[0])
		if subtitle != "" {
			return errors.New("unique app still repeats its ID")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fakePhonePrivacy) Devices(context.Context) ([]phoneprivacy.Device, error) {
	return []phoneprivacy.Device{{Serial: "test-one", Model: "Test One"}, {Serial: "test-two", Model: "Test Two"}}, nil
}
func (f *fakePhonePrivacy) Scan(_ context.Context, serial string) (phoneprivacy.Snapshot, error) {
	f.scans++
	if f.scanError != nil {
		return phoneprivacy.Snapshot{}, f.scanError
	}
	s := f.snapshot
	s.Serial = serial
	s.Packages = append([]phoneprivacy.Package(nil), s.Packages...)
	return s, nil
}
func (f *fakePhonePrivacy) Plan(_ context.Context, s phoneprivacy.Snapshot, pkg string, action phoneprivacy.Action) (phoneprivacy.Plan, error) {
	f.plans++
	f.lastAction = action
	if f.planError != nil {
		return phoneprivacy.Plan{}, f.planError
	}
	return phoneprivacy.Plan{ID: "synthetic-plan", Serial: s.Serial, User: s.User, Package: pkg, Action: action, Summary: "仅对当前用户 10 停用 com.example.optional，可恢复原状态。"}, nil
}
func (f *fakePhonePrivacy) Apply(_ context.Context, p phoneprivacy.Plan) (phoneprivacy.Record, error) {
	f.applies++
	for i := range f.snapshot.Packages {
		if f.snapshot.Packages[i].Name == p.Package {
			f.snapshot.Packages[i].EnabledState = 3
			f.snapshot.Packages[i].CanDisable = false
			f.snapshot.Packages[i].CanRestore = true
		}
	}
	return phoneprivacy.Record{ID: "synthetic-result", Status: "verified"}, nil
}

func (f *fakePhonePrivacy) Audit(_ context.Context, s phoneprivacy.Snapshot, pkg string) (phoneprivacy.Audit, error) {
	return phoneprivacy.Audit{Package: pkg, Summary: "APK 静态审计", Permissions: []string{"android.permission.INTERNET"}, Endpoints: []string{"telemetry.example.test:443"}, Partial: true, Warnings: []string{"合成测试数据"}}, nil
}

// Drain only this hidden application's work callbacks. No native clicks,
// executable discovery, device connections or mutation are performed.
func finishHiddenWork(a *application) error {
	deadline := time.Now().Add(3 * time.Second)
	for {
		a.queueMu.Lock()
		q := a.queue
		a.queue = nil
		a.queueMu.Unlock()
		for _, fn := range q {
			fn()
		}
		if !a.working {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("synthetic work did not complete")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHiddenPhonePrivacySelectionConfirmationAndState(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		fake := &fakePhonePrivacy{snapshot: phoneprivacy.Snapshot{User: 10, ProtectionComplete: true, Packages: []phoneprivacy.Package{
			{Name: "com.example.optional", Label: "可选统计组件", UID: 1010101, Version: "1", VersionName: "1.0", EnabledState: 0, System: true, Installed: true, IdentityComplete: true, CanDisable: true, CanUninstall: true, Evidence: privacycatalog.Match("com.mobiletools.systemhelper"), SigningStatus: "未读取签名"},
			{Name: "com.example.core", Label: "关键系统组件", UID: 1001000, Version: "1", EnabledState: 0, System: true, Installed: true, IdentityComplete: true, ProtectedReason: "系统共享 UID", SharedPackages: []string{"com.example.core", "com.example.shared"}},
		}}}
		a.phone.makeClient = func(string, string) (phonePrivacyClient, error) { return fake, nil }
		a.command(idPhonePrivacy, 0)
		if textOf(a.controls[idPhoneRefreshDevices], 64) != "正在查找…" || enabledNow(a.controls[idPhoneRefreshDevices]) {
			return errors.New("device lookup lacks busy feedback")
		}
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if a.page != "phone" || len(a.phone.devices) != 2 || a.phone.serial != "" || enabledNow(a.controls[idPhoneScan]) || fake.scans != 0 {
			return errors.New("phone page selected or scanned a device automatically")
		}
		if !strings.Contains(a.notice, "找到 2 台手机") || !strings.Contains(textOf(a.controls[idPhoneDetails], 8192), "再次确认") {
			return errors.New("device lookup lacks a result or next-step guidance")
		}
		if err := capture(a, "desktop-phone-select-device"); err != nil {
			return err
		}
		for _, id := range []int{idPhoneDisable, idPhoneRestore, idPhoneUninstall} {
			if enabledNow(a.controls[id]) {
				return errors.New("empty phone page permits mutation")
			}
		}
		sendMessage.Call(a.controls[idPhoneDevices], 0x14e, 1, 0)
		a.command(idPhoneDevices, 1)
		if a.phone.serial != "test-one" || !enabledNow(a.controls[idPhoneScan]) {
			return errors.New("explicit USB selection failed")
		}
		a.command(idPhoneScan, 0)
		if textOf(a.controls[idPhoneScan], 64) != "正在扫描…" || enabledNow(a.controls[idPhoneScan]) {
			return errors.New("phone scan lacks busy feedback")
		}
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if fake.scans != 1 || len(a.phone.rows) != 2 || a.phone.scan.User != 10 {
			return errors.New("phone scan result missing")
		}
		if enabledNow(a.controls[idPhoneDisable]) {
			return errors.New("scan automatically selected a mutation target")
		}
		if textOf(a.controls[idPhoneScan], 64) != "重新扫描" || !strings.Contains(textOf(a.controls[idPhoneDetails], 8192), "选择一个应用") {
			return errors.New("scan completion lacks the next step")
		}
		sendMessage.Call(a.controls[idPhonePackages], 0x186, 0, 0)
		a.command(idPhonePackages, 1)
		if !enabledNow(a.controls[idPhoneDisable]) || !enabledNow(a.controls[idPhoneUninstall]) || enabledNow(a.controls[idPhoneRestore]) {
			return errors.New("package eligibility not reflected in buttons")
		}
		details := textOf(a.controls[idPhoneDetails], 8192)
		impact := a.phone.rows[0].Evidence[0].Impact.Zh
		if strings.Count(details, impact) != 1 || strings.Contains(details, "1010101") || strings.Contains(details, "样本") || strings.Contains(details, "https://") {
			return errors.New("selected package should show practical impact once and keep technical data out of the overview")
		}
		sendMessage.Call(a.controls[idPhonePackages], 0x186, 1, 0)
		a.command(idPhonePackages, 1)
		plain := textOf(a.controls[idPhoneDetails], 8192)
		if !strings.Contains(plain, "系统预装 · 已启用") || !strings.Contains(plain, "未命中公开隐私记录") || strings.Contains(plain, impact) {
			return errors.New("package without public evidence should carry an honest plain-language note")
		}
		sendMessage.Call(a.controls[idPhonePackages], 0x186, 0, 0)
		a.command(idPhonePackages, 1)
		original := a.phone.rows[0]
		for _, reason := range []string{"单独设置的组件", "出厂版本"} {
			a.phone.rows[0].HasComponentOverrides = reason == "单独设置的组件"
			a.phone.rows[0].UpdatedSystem = reason == "出厂版本"
			a.phone.rows[0].CanUninstall = false
			a.command(idPhonePackages, 1)
			details := textOf(a.controls[idPhoneDetails], 8192)
			if enabledNow(a.controls[idPhoneUninstall]) || !enabledNow(a.controls[idPhoneDisable]) || !strings.Contains(details, reason) || !strings.Contains(details, "可改用停用") {
				return errors.New("uninstall protection lacks a specific reason or alternative")
			}
			if reason == "出厂版本" {
				if err := capture(a, "desktop-phone-uninstall-locked"); err != nil {
					return err
				}
			}
		}
		a.phone.rows[0] = original
		a.command(idPhonePackages, 1)
		if a.primaryAction(idPhonePackages) != 0 || a.primaryAction(idPhoneSearch) != 0 {
			return errors.New("Enter can mutate a list/search selection")
		}
		if err := capture(a, "desktop-phone-privacy"); err != nil {
			return err
		}
		a.command(idPhoneAudit, 0)
		if textOf(a.controls[idPhoneAudit], 64) != "正在读取…" || enabledNow(a.controls[idPhoneAudit]) {
			return errors.New("static audit lacks busy feedback")
		}
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		auditDetails := textOf(a.controls[idPhoneDetails], 65536)
		if a.page != "phone-audit" || !strings.Contains(auditDetails, "不代表发生过实际传输") || !strings.Contains(auditDetails, "UID 1010101") || fake.applies != 0 {
			return errors.New("read-only audit did not preserve evidence boundaries")
		}
		if err := capture(a, "desktop-phone-audit"); err != nil {
			return err
		}
		a.command(idBack, 0)
		if a.page != "phone" || a.phone.selected != "com.example.optional" {
			return errors.New("audit back lost selected package")
		}
		confirmations := 0
		a.phone.confirm = func(title, summary string) bool { confirmations++; return false }
		a.command(idPhoneDisable, 0)
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if confirmations != 1 || fake.plans != 1 || fake.applies != 0 {
			return errors.New("cancelled confirmation still changed device")
		}
		if a.notice != "未更改手机" {
			return errors.New("cancelled confirmation lacks feedback")
		}
		fake.planError = errors.New("设备用户已变化，请重新扫描")
		a.command(idPhoneDisable, 0)
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if confirmations != 1 || fake.applies != 0 || !strings.Contains(a.notice, "用户已变化") {
			return errors.New("failed preflight reached confirmation or mutation")
		}
		fake.planError = nil
		a.phone.confirm = func(title, summary string) bool { confirmations++; return strings.Contains(summary, "当前用户 10") }
		a.command(idPhoneDisable, 0)
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if fake.applies != 1 || fake.scans != 2 || enabledNow(a.controls[idPhoneDisable]) || !enabledNow(a.controls[idPhoneRestore]) {
			return errors.New("confirmed operation did not refresh eligibility")
		}
		if !strings.Contains(a.notice, "已停用") || !strings.Contains(a.notice, "恢复应用") || !strings.Contains(textOf(a.controls[idPhoneDetails], 8192), "可按本机记录恢复") {
			return errors.New("completed disable lacks recovery guidance")
		}
		if err := capture(a, "desktop-phone-disabled"); err != nil {
			return err
		}
		a.phone.confirm = func(title, summary string) bool { confirmations++; return false }
		a.command(idPhoneRestore, 0)
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if fake.lastAction != phoneprivacy.RestoreAction || fake.applies != 1 || textOf(a.controls[idPhoneRestore], 64) != "恢复应用" {
			return errors.New("ordinary restore used wrong action or ignored cancellation")
		}
		fake.snapshot.Packages[0].CanRestore = false
		fake.snapshot.Packages[0].NeedsRecoveryReview = true
		fake.snapshot.Packages[0].RecoveryWarning = "上次恢复中断，可能覆盖之后的手动修改。"
		a.scanPhone()
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		sendMessage.Call(a.controls[idPhonePackages], 0x186, 0, 0)
		a.command(idPhonePackages, 1)
		if !enabledNow(a.controls[idPhoneRestore]) || textOf(a.controls[idPhoneRestore], 64) != "核对恢复" || !strings.Contains(textOf(a.controls[idPhoneDetails], 8192), fake.snapshot.Packages[0].RecoveryWarning) {
			return errors.New("interrupted restore lacks explicit review action and warning")
		}
		plansBefore := fake.plans
		a.preparePhoneAction(phoneprivacy.RestoreAction)
		if fake.plans != plansBefore || a.working {
			return errors.New("interrupted restore permitted ordinary restore action")
		}
		a.command(idPhoneRestore, 0)
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if fake.lastAction != phoneprivacy.ReviewRestoreAction || fake.applies != 1 {
			return errors.New("reviewed restore used wrong action or ignored cancellation")
		}
		setText(a.controls[idPhoneSearch], "关")
		sendMessage.Call(a.controls[idPhoneSearch], 0xb1, 1, 1)
		sendMessage.Call(a.controls[idPhoneSearch], 0xc2, 1, uintptr(unsafe.Pointer(utf("键"))))
		if textOf(a.controls[idPhoneSearch], 256) != "关键" || len(a.phone.rows) != 1 || a.phone.rows[0].Name != "com.example.core" {
			return errors.New("search did not filter by application label")
		}
		if err := capture(a, "desktop-phone-search-typed"); err != nil {
			return err
		}
		var textBounds rect
		sendMessage.Call(a.controls[idPhoneSearch], 0xb2, 0, uintptr(unsafe.Pointer(&textBounds)))
		if textBounds.right <= textBounds.left || textBounds.bottom <= textBounds.top {
			return errors.New("native search text area has no room to draw")
		}
		sendMessage.Call(a.controls[idPhonePackages], 0x186, 0, 0)
		a.command(idPhonePackages, 1)
		a.command(idPhoneUninstall, 0)
		if enabledNow(a.controls[idPhoneUninstall]) || fake.applies != 1 {
			return errors.New("protected package bypassed button guard")
		}
		if err := capture(a, "desktop-phone-protected"); err != nil {
			return err
		}
		sendMessage.Call(a.controls[idPhoneDevices], 0x14e, 2, 0)
		a.command(idPhoneDevices, 1)
		if a.phone.serial != "test-two" || a.phone.scan != nil || len(a.phone.rows) != 0 || enabledNow(a.controls[idPhoneRestore]) {
			return errors.New("switching phone retained prior phone actions")
		}
		if textOf(a.controls[idPhoneSearch], 256) != "" {
			return errors.New("switching phone retained the previous device search")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHiddenPhonePrivacyFocusIsSuppressed(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		if !a.hidden {
			return errors.New("hidden mode was not retained by application")
		}
		style, _, _ := user.NewProc("GetWindowLongW").Call(a.hwnd, ^uintptr(15))
		if style&0x10000000 != 0 {
			return errors.New("hidden acceptance window is visible")
		}
		searchStyle, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[idPhoneSearch], ^uintptr(19))
		if searchStyle&0x200 != 0 {
			return errors.New("search edit retains a second native edge inside the page frame")
		}
		var cue [256]uint16
		cueRead, _, _ := sendMessage.Call(a.controls[idPhoneSearch], 0x1502, uintptr(unsafe.Pointer(&cue[0])), uintptr(len(cue)))
		t.Logf("native search cue readback supported=%t; first code unit=%d", cueRead != 0, cue[0])
		getFocus := user.NewProc("GetFocus")
		before, _, _ := getFocus.Call()
		for _, id := range []int{idCode, idForwards, idLaunch, idUsername, idPhoneDevices, idPhoneDetails} {
			a.focus(id)
			after, _, _ := getFocus.Call()
			if after != before {
				return errors.New("hidden navigation changed keyboard focus")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHiddenPhoneMutationRefreshFailureClearsActions(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		fake := &fakePhonePrivacy{snapshot: phoneprivacy.Snapshot{Serial: "test-one", User: 10, ProtectionComplete: true, Packages: []phoneprivacy.Package{
			{Name: "com.example.optional", UID: 1010101, Installed: true, IdentityComplete: true, CanDisable: true},
		}}}
		a.page = "phone"
		a.phone.client = fake
		a.phone.serial = "test-one"
		a.phone.scan = &fake.snapshot
		a.phone.confirm = func(string, string) bool { return true }
		a.filterPhonePackages()
		a.render()
		sendMessage.Call(a.controls[idPhonePackages], 0x186, 0, 0)
		a.command(idPhonePackages, 1)
		fake.scanError = errors.New("synthetic USB connection lost")
		a.command(idPhoneDisable, 0)
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if fake.applies != 1 || a.phone.scan != nil || !strings.Contains(a.notice, "操作已完成，但无法刷新列表") {
			return errors.New("completed mutation with failed refresh was not clearly reported")
		}
		for _, id := range []int{idPhoneDisable, idPhoneRestore, idPhoneUninstall, idPhoneAudit} {
			if enabledNow(a.controls[id]) {
				return errors.New("failed refresh retained actions from the previous scan")
			}
		}
		if !enabledNow(a.controls[idPhoneScan]) {
			return errors.New("failed refresh does not offer a fresh scan")
		}
		return capture(a, "desktop-phone-refresh-needed")
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHiddenPhonePrivacyLayoutAndBusyGuards(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.page = "phone"
		a.render()
		adbHiddenStyle, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[idPhonePickADB], ^uintptr(15))
		if adbHiddenStyle&0x10000000 == 0 {
			return errors.New("ADB picker should be visible when ADB discovery has not succeeded")
		}
		a.phone.client = &fakePhonePrivacy{}
		a.render()
		adbShownStyle, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[idPhonePickADB], ^uintptr(15))
		if adbShownStyle&0x10000000 != 0 {
			return errors.New("ADB picker should stay hidden when ADB is already available")
		}
		getRect := user.NewProc("GetWindowRect")
		for _, size := range []struct{ dpi, width, height int32 }{{96, 960, 700}, {144, 1366, 728}, {192, 1920, 1040}, {96, 800, 480}} {
			a.dpi = size.dpi
			a.graphics()
			setWindowPos.Call(a.hwnd, 0, 0, 0, signed(size.width), signed(size.height), 0x16|0x400)
			a.render()
			var bounds rect
			var origin point
			getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&bounds)))
			user.NewProc("ClientToScreen").Call(a.hwnd, uintptr(unsafe.Pointer(&origin)))
			for _, id := range []int{idBack, idPhonePickADB, idPhoneDevices, idPhoneRefreshDevices, idPhoneScan, idPhoneSearch, idPhoneAudit, idPhonePackages, idPhoneDetails, idPhoneDisable, idPhoneRestore, idPhoneUninstall} {
				var c rect
				getRect.Call(a.controls[id], uintptr(unsafe.Pointer(&c)))
				if c.left < origin.x || c.right > origin.x+bounds.right || c.top < origin.y || c.bottom > origin.y+bounds.bottom-a.s(44) {
					return fmt.Errorf("phone control %d outside %dx%d @ %d DPI: %+v", id, size.width, size.height, size.dpi, c)
				}
			}
			var search, scan, audit, uninstall rect
			getRect.Call(a.controls[idPhoneSearch], uintptr(unsafe.Pointer(&search)))
			getRect.Call(a.controls[idPhoneScan], uintptr(unsafe.Pointer(&scan)))
			getRect.Call(a.controls[idPhoneAudit], uintptr(unsafe.Pointer(&audit)))
			getRect.Call(a.controls[idPhoneUninstall], uintptr(unsafe.Pointer(&uninstall)))
			frame := a.phoneSearchBounds()
			if search.left != origin.x+a.s(frame.left+10) || search.right-search.left < a.s(140) || search.right > scan.left-a.s(22) || search.top != scan.top+a.s(8) || search.bottom > scan.bottom-a.s(7) {
				return errors.New("search label, edit and scan action overlap or do not align")
			}
			if a.s(frame.top) != scan.top-origin.y || a.s(frame.bottom) != scan.bottom-origin.y || !a.focusPhoneSearchAt(point{a.s(frame.left + 2), a.s(frame.top + 2)}) || a.focusPhoneSearchAt(point{a.s(frame.left - 1), a.s(frame.top)}) {
				return errors.New("search frame alignment or padding hit area is incorrect")
			}
			if audit.top != uninstall.top || audit.bottom != uninstall.bottom || audit.left >= uninstall.left {
				return errors.New("detail action does not align with the app action row")
			}
			var details rect
			getRect.Call(a.controls[idPhoneDetails], uintptr(unsafe.Pointer(&details)))
			detailFrame := a.phoneDetailsBounds()
			if details.left != origin.x+a.s(detailFrame.left+10) || details.top != origin.y+a.s(detailFrame.top+8) || details.right > origin.x+a.s(detailFrame.right-8) || details.bottom > origin.y+a.s(detailFrame.bottom-7) {
				return errors.New("details control overlaps its padded frame")
			}
			var stop, restore, remove rect
			getRect.Call(a.controls[idPhoneDisable], uintptr(unsafe.Pointer(&stop)))
			getRect.Call(a.controls[idPhoneRestore], uintptr(unsafe.Pointer(&restore)))
			getRect.Call(a.controls[idPhoneUninstall], uintptr(unsafe.Pointer(&remove)))
			if stop.top != restore.top || restore.top != remove.top || stop.bottom != remove.bottom || stop.right >= restore.left || restore.right >= remove.left {
				return errors.New("phone action buttons overlap or do not align")
			}
		}
		a.working = true
		a.render()
		for _, id := range []int{idPhonePrivacy, idPhonePickADB, idPhoneRefreshDevices, idPhoneScan, idPhoneAudit, idPhoneDisable, idPhoneRestore, idPhoneUninstall} {
			if enabledNow(a.controls[id]) {
				return errors.New("busy phone action remained enabled")
			}
		}
		a.command(idPhonePrivacy, 0)
		a.working = false
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func phoneHintText(a *application, id int) string {
	if a.tips == nil || a.tips.hwnd == 0 {
		return ""
	}
	buffer := make([]uint16, 256)
	info := tooltipInfo{owner: a.hwnd, id: a.controls[id], text: &buffer[0]}
	info.size = tooltipInfoSize
	sendMessage.Call(a.tips.hwnd, 0x0400+56, uintptr(len(buffer)), uintptr(unsafe.Pointer(&info)))
	return windows.UTF16ToString(buffer)
}

func TestHiddenPhoneActionHintsExplainDisabledButtons(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		fake := &fakePhonePrivacy{snapshot: phoneprivacy.Snapshot{User: 10, ProtectionComplete: true, Packages: []phoneprivacy.Package{
			{Name: "com.example.optional", Label: "可选统计组件", UID: 1010101, Version: "1", EnabledState: 0, System: true, Installed: true, IdentityComplete: true, CanDisable: true, CanUninstall: true},
			{Name: "com.example.core", Label: "关键系统组件", UID: 1001000, Version: "1", EnabledState: 0, System: true, Installed: true, IdentityComplete: true, ProtectedReason: "系统共享 UID", SharedPackages: []string{"com.example.core", "com.example.shared"}},
		}}}
		a.phone.makeClient = func(string, string) (phonePrivacyClient, error) { return fake, nil }
		a.page = "phone"
		a.render()
		if hint := phoneHintText(a, idPhoneDisable); !strings.Contains(hint, "先选择手机并扫描应用") {
			return fmt.Errorf("unscanned disable hint = %q", hint)
		}
		a.phone.serial = "test-one"
		a.phone.scan = &phoneprivacy.Snapshot{Serial: "test-one", User: 10, Packages: fake.snapshot.Packages}
		a.filterPhonePackages()
		a.render()
		if hint := phoneHintText(a, idPhoneDisable); !strings.Contains(hint, "先在上方列表选择一个应用") {
			return fmt.Errorf("unselected disable hint = %q", hint)
		}
		a.phone.selected = "com.example.core"
		a.filterPhonePackages()
		a.render()
		if hint := phoneHintText(a, idPhoneDisable); !strings.Contains(hint, "共用系统身份") {
			return fmt.Errorf("protected disable hint = %q", hint)
		}
		if hint := phoneHintText(a, idPhoneUninstall); !strings.Contains(hint, "共用系统身份") {
			return fmt.Errorf("protected uninstall hint = %q", hint)
		}
		if hint := phoneHintText(a, idPhoneRestore); !strings.Contains(hint, "没有可恢复") {
			return fmt.Errorf("restore hint = %q", hint)
		}
		a.phone.selected = "com.example.optional"
		a.filterPhonePackages()
		a.render()
		if hint := phoneHintText(a, idPhoneDisable); !strings.Contains(hint, "可随时恢复") {
			return fmt.Errorf("available disable hint = %q", hint)
		}
		a.phone.rows[0].CanUninstall = false
		a.phone.rows[0].UpdatedSystem = true
		a.render()
		if hint := phoneHintText(a, idPhoneUninstall); !strings.Contains(hint, "出厂版本") {
			return fmt.Errorf("updated-system uninstall hint = %q", hint)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

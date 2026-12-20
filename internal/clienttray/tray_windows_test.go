//go:build windows

package clienttray

import (
	"errors"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// Pure checks only: no windows, tray icons, SCM operations or processes.
func TestNotificationABISizes(t *testing.T) {
	var d iconData
	size, tip, version := uintptr(956), uintptr(24), uintptr(800)
	if unsafe.Sizeof(uintptr(0)) == 8 {
		size, tip, version = 976, 40, 816
	}
	if unsafe.Sizeof(d) != size || unsafe.Offsetof(d.tip) != tip || unsafe.Offsetof(d.version) != version {
		t.Fatal("NOTIFYICONDATAW layout does not match shell32")
	}
}

func TestTrayActivationIgnoresDuplicateMouseEvents(t *testing.T) {
	for _, event := range []uintptr{0x400, 0x401, wmContextMenu} {
		if !activated(true, 0, iconID<<16|event) || activated(true, 0, 2<<16|event) {
			t.Fatalf("unexpected v4 activation for event %x", event)
		}
	}
	for _, event := range []uintptr{0x202, 0x205} {
		if activated(true, 0, iconID<<16|event) || !activated(false, iconID, event) {
			t.Fatalf("mouse callback dispatched twice for event %x", event)
		}
	}
	if activated(false, iconID, 0x200) {
		t.Fatal("hover must not open a popup")
	}
}

func TestTrayDoubleClickTogglesOnceWithoutOpeningMenu(t *testing.T) {
	for _, v4 := range []bool{true, false} {
		c := iconClick{}
		send := func(event uintptr) clickAction {
			if v4 {
				return c.event(true, 123, iconID<<16|event)
			}
			return c.event(false, iconID, event)
		}
		up, right := uintptr(0x202), uintptr(0x205)
		if v4 {
			up, right = 0x400, wmContextMenu
			if send(0x202) != ignoreClick {
				t.Fatal("duplicate mouse callback")
			}
		}
		if send(0x201) != ignoreClick || send(up) != delayMenu {
			t.Fatal("the first click must wait for the system double-click interval")
		}
		c.armed = true
		if send(0x203) != toggleWindow {
			t.Fatal("double-click must toggle")
		}
		c.armed = false
		if send(up) != ignoreClick || send(right) != immediateMenu {
			t.Fatal("trailing release opened a menu or right-click was delayed")
		}
		c.armed = true
		if send(up) != toggleWindow {
			t.Fatal("two selection notifications should also toggle")
		}
		if c.event(true, 0, 2<<16|0x203) != ignoreClick || c.event(false, 2, 0x203) != ignoreClick {
			t.Fatal("foreign icon toggled the window")
		}
	}
}

func TestMenuFocusIsBoundToOneTrayAndOneUserRequest(t *testing.T) {
	if validTrayPID(0) || validTrayPID(^uint32(0)) || !validTrayPID(2000) {
		t.Fatal("foreground grant must be scoped to an individual process")
	}
	icon := tray{working: refresh, pending: &menuRequest{point: point{1, 2}}}
	if icon.deactivate() || icon.pending != nil {
		t.Fatal("pending menu would steal focus after switching windows")
	}
	icon.popup, icon.tracking = true, true
	if !icon.deactivate() {
		t.Fatal("a menu tracking in the background would remain open")
	}
	icon.tracking = false
	if icon.deactivate() {
		t.Fatal("a status dialog is not a tracking menu")
	}
}

func TestOnlyKeyboardMenusReturnFocusToTheTray(t *testing.T) {
	for _, tc := range []struct {
		version4 bool
		w, l     uintptr
		keyboard bool
	}{
		{true, 12, iconID<<16 | 0x400, false},
		{true, 12, iconID<<16 | wmContextMenu, false},
		{false, iconID, 0x205, false},
		{true, 12, iconID<<16 | 0x401, true},
		{true, 0xffffffff, iconID<<16 | wmContextMenu, true},
	} {
		req := menuRequest{keyboard: keyboardActivation(tc.version4, tc.w, tc.l)}
		if req.returnFocus(0, true) != tc.keyboard || req.returnFocus(reconnect, true) != tc.keyboard ||
			req.returnFocus(exitTray, true) || req.returnFocus(openDesktop, true) ||
			req.returnFocus(firstShortcut, true) || req.returnFocus(0, false) {
			t.Fatalf("incorrect focus after activation %+v", tc)
		}
	}
	icon := tray{working: refresh}
	icon.openMenu(menuRequest{keyboard: true})
	if !icon.pending.keyboard {
		t.Fatal("keyboard origin lost during refresh")
	}
	icon.deactivate()
	icon.openMenu(menuRequest{})
	if icon.pending.keyboard {
		t.Fatal("desktop request inherited previous keyboard focus")
	}
}

func TestDesktopRequestsAreLimitedToTrayUI(t *testing.T) {
	icon := tray{added: true}
	var posted []uintptr
	queue := func(msg uintptr) bool {
		posted = append(posted, msg)
		return true
	}
	if !icon.acceptRequest(wmProbe, 0, 0, queue) || len(posted) != 0 {
		t.Fatal("status probe requested a popup")
	}
	for _, a := range []action{connect, disconnect, reconnect} {
		if icon.acceptRequest(uintptr(a), 0, 0, queue) ||
			icon.acceptRequest(wmShowMenu, uintptr(a), 0, queue) ||
			icon.acceptRequest(wmCloseTray, 0, uintptr(a), queue) {
			t.Fatal("tray message accepted a service control")
		}
	}
	if !icon.acceptRequest(wmShowMenu, 0, 0, queue) || !icon.acceptRequest(wmCloseTray, 0, 0, queue) ||
		!slices.Equal(posted, []uintptr{wmDisplayMenu, wmClose}) {
		t.Fatalf("unexpected local messages: %v", posted)
	}
	icon.exiting = true
	if icon.acceptRequest(wmShowMenu, 0, 0, queue) || icon.acceptRequest(wmProbe, 0, 0, queue) ||
		!icon.acceptRequest(wmCloseTray, 0, 0, queue) || len(posted) != 2 {
		t.Fatal("closing tray accepted a popup or repeated the exit request")
	}
}

func TestExplicitMenuWaitsForCurrentRefresh(t *testing.T) {
	icon := tray{working: refresh}
	if icon.pending != nil {
		t.Fatal("logon should be silent")
	}
	pos := menuRequest{point: point{x: -540, y: 710}}
	icon.openMenu(pos)
	if icon.pending == nil || *icon.pending != pos || icon.working != refresh {
		t.Fatal("explicit launch lost the pointer position or restarted an active refresh")
	}
	icon.popup = true
	icon.openMenu(menuRequest{})
	if *icon.pending != pos {
		t.Fatal("duplicate request replaced an open menu")
	}
}

func TestTooltipTracksHandshakeAndDoesNotClaimUnsynchronizedState(t *testing.T) {
	icon := tray{watching: true, state: snapshot{state: svc.Running, label: "正在连接"}}
	if icon.tip() != "正在连接" {
		t.Fatal("lost initial phase")
	}
	icon.working = reconnect
	icon.statusChanged()
	icon.statusChanged()
	if !icon.stale || icon.tip() != "正在重新连接…" || icon.working != reconnect {
		t.Fatal("refresh replaced command or lost handshake notification")
	}
	icon.working = 0
	icon.state.label = "已连接"
	if icon.tip() != "已连接" {
		t.Fatal("tooltip did not reflect the new handshake")
	}
	icon.watching = false
	if icon.tip() != "点击查看状态" {
		t.Fatal("trusting a stale snapshot without notifications")
	}
}

func TestNotificationsNeverDisplaceMenuOrShutdown(t *testing.T) {
	icon := tray{popup: true, watching: true}
	icon.statusChanged()
	if !icon.stale || icon.working != 0 {
		t.Fatal("refresh competing with a menu command")
	}
	icon.popup, icon.working = false, refresh
	pos := menuRequest{point: point{10, 20}}
	icon.openMenu(pos)
	icon.statusChanged()
	if !icon.stale || icon.pending == nil || *icon.pending != pos {
		t.Fatal("status change lost a pending menu")
	}
	icon.exiting, icon.working, icon.stale = true, 0, false
	icon.statusChanged()
	if icon.stale || icon.working != 0 {
		t.Fatal("refresh after tray shutdown")
	}
}

func TestMenuOnlyOffersValidActions(t *testing.T) {
	for _, test := range []struct {
		state svc.State
		busy  action
		want  []action
	}{
		{svc.Running, 0, []action{openDesktop, details, disconnect, reconnect, exitTray}},
		{svc.Stopped, 0, []action{openDesktop, details, connect, exitTray}},
		{svc.StartPending, 0, []action{openDesktop, details, exitTray}},
		{svc.StopPending, 0, []action{openDesktop, details, exitTray}},
		{0, 0, []action{openDesktop, details, exitTray}},
		{svc.Running, reconnect, []action{exitTray}},
		{svc.Stopped, connect, []action{exitTray}},
	} {
		items := menu(serviceSnapshot(test.state, nil), test.busy)
		var enabled []action
		for _, item := range items {
			if item.enabled {
				enabled = append(enabled, item.id)
			}
		}
		if !slices.Equal(enabled, test.want) {
			t.Fatalf("state %v, busy %d: enabled %v", test.state, test.busy, enabled)
		}
	}
}

func TestTrayOnlyUserControlsMutateService(t *testing.T) {
	var calls []action
	s := service{
		query:      func() (svc.State, error) { return svc.Running, nil },
		statusText: func() string { return "等待网络" },
		start:      func() error { calls = append(calls, connect); return nil },
		stop:       func() error { calls = append(calls, disconnect); return nil },
		restart:    func() error { calls = append(calls, reconnect); return nil },
	}
	// Refresh at launch or after Explorer restarts never opens a dialog.
	if got := s.run(refresh); got.label != "等待网络" || got.message != "" {
		t.Fatal("service state was mistaken for a connected tunnel or raised an unsolicited dialog")
	}
	if got := s.run(details); got.message != "等待网络" {
		t.Fatal("status did not show the current connection phase")
	}
	s.run(exitTray)
	s.run(0)
	if len(calls) != 0 {
		t.Fatal("status, exit or an unknown command modified the service")
	}
	for _, a := range []action{connect, reconnect, disconnect, exitTray} {
		s.run(a)
	}
	if !slices.Equal(calls, []action{connect, reconnect, disconnect}) {
		t.Fatal("service commands were duplicated, reversed or triggered by exit")
	}
}

func TestTrayDoesNotExposeRawErrorOrUnexpectedStatus(t *testing.T) {
	s := service{
		query:      func() (svc.State, error) { return svc.Running, nil },
		statusText: func() string { return "unexpected file contents" },
		stop:       func() error { return errors.New("sensitive path") },
	}
	if got := s.run(details); got.message != "后台运行中" {
		t.Fatal("unexpected status text reached the dialog")
	}
	if got := s.run(disconnect); got.message != "操作未完成，请查看连接状态后重试。" {
		t.Fatal("raw control error escaped or action failed silently")
	}
	if got := serviceSnapshot(0, windows.ERROR_SERVICE_DOES_NOT_EXIST); got.label != "未安装后台服务" {
		t.Fatal("missing service was reported as a disconnected client")
	}
}

func TestStoppedTrayDistinguishesFailedAuthorizationFromDisconnect(t *testing.T) {
	for _, tc := range []struct{ phase, want string }{
		{"连接失败", "连接失败"},
		{"已断开", "未连接"},
		{"已连接", "未连接"},
	} {
		s := service{
			query:      func() (svc.State, error) { return svc.Stopped, nil },
			statusText: func() string { return tc.phase },
		}
		if got := s.run(details); got.message != tc.want || got.label != tc.want || got.state != svc.Stopped {
			t.Fatalf("phase %q: %#v", tc.phase, got)
		}
	}
}

func TestTrayRefusedDeviceOffersOnlyExplicitRecheck(t *testing.T) {
	s := service{
		query:      func() (svc.State, error) { return svc.Stopped, nil },
		statusText: func() string { return "设备授权无效" },
	}
	got := s.run(refresh)
	if got.label != "设备授权无效" || got.message != "" {
		t.Fatalf("refusal was hidden or raised a dialog: %+v", got)
	}
	found := false
	for _, item := range menu(got.snapshot, 0) {
		if item.id == connect && item.enabled && item.label == "重新核验并连接" {
			found = true
		}
		if item.label == "连接" || item.id == reconnect || item.id.isShortcut() {
			t.Fatalf("unexpected action on refused device: %+v", item)
		}
	}
	if !found || s.run(details).message == "" {
		t.Fatal("missing recheck action or guidance")
	}
}

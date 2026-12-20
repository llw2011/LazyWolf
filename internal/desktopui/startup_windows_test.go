//go:build windows

package desktopui

import (
	"fmt"
	"testing"

	"lazywolf/internal/clientserviceid"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
)

func TestBackgroundActionsAndStaleLaunch(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		const name = "Home"
		rdp := desktop.Service{ID: "desk", Name: "书房电脑", Kind: "rdp", Protocol: "tcp", LocalAddress: "127.0.0.1:51342"}
		ssh := desktop.Service{ID: "terminal", Name: "家庭服务器", Kind: "ssh", Protocol: "tcp", LocalAddress: "127.0.0.1:51343"}
		view := clientsvc.DesktopView{PID: 42, Profile: clientserviceid.ID("test", name), Phase: "已连接", Services: []desktop.Service{rdp, ssh,
			{ID: "photos", Name: "家庭相册", Kind: "http", Protocol: "tcp", LocalAddress: "127.0.0.1:51344"}}}
		a.startup = startupState{data: "test", lookup: func(data, n string) bool { return n == name }, read: func() (clientsvc.DesktopView, error) { return view, nil }}
		raw := desktop.Snapshot{Revision: 100, Selected: name, State: desktop.StateIdle, Profiles: []desktop.ProfileSummary{{Name: name}, {Name: "work"}}}
		a.apply(raw)
		if !a.managed() || a.snapshot.Active != "" || !enabledNow(a.controls[idOpen]) || textOf(a.controls[idOpen], 64) != "打开「书房电脑」" || !enabledNow(a.controls[idCopy]) || !a.confirmService(rdp) {
			return fmt.Errorf("managed actions unavailable")
		}
		if err := capture(a, "desktop-background-services"); err != nil {
			return err
		}
		view.NeedsUpdate = true
		a.apply(raw)
		if !a.startup.needsUpdate || len(a.snapshot.Services) != 0 || enabledNow(a.controls[idOpen]) || enabledNow(a.controls[idCopy]) {
			return fmt.Errorf("legacy shortcuts allowed without explicit app metadata")
		}
		view.NeedsUpdate = false
		a.apply(raw)
		a.showSSH(ssh.ID)
		if a.page != "launch" || a.launchService != ssh {
			return fmt.Errorf("SSH shortcut didn't open credential selection")
		}
		view.Services = view.Services[:1]
		a.apply(raw)
		if a.page != "home" || a.launchService.ID != "" || a.confirmService(ssh) {
			return fmt.Errorf("withdrawn SSH identity was retained")
		}
		view.PID++
		if a.confirmService(rdp) {
			return fmt.Errorf("reused address survived service restart")
		}
		view.Phase = "正在重新连接"
		a.apply(raw)
		if len(a.snapshot.Services) != 0 || enabledNow(a.controls[idOpen]) || a.snapshot.State != desktop.StateReconnecting {
			return fmt.Errorf("stale actions while reconnecting")
		}
		view.Phase = "已连接"
		view.Profile = clientserviceid.ID("different", name)
		a.apply(raw)
		if len(a.snapshot.Services) != 0 || enabledNow(a.controls[idOpen]) {
			return fmt.Errorf("wrong background profile")
		}
		raw.Selected = "work"
		a.apply(raw)
		if a.managed() || a.snapshot.State != desktop.StateIdle || len(a.snapshot.Services) != 0 {
			return fmt.Errorf("background actions leaked into unrelated profile")
		}
		a.attachBackground(view.Profile)
		a.apply(desktop.Snapshot{Revision: 101})
		if !a.managed() || !a.confirmService(rdp) || !enabledNow(a.controls[idAdvanced]) || enabledNow(a.controls[idStartup]) || enabledNow(a.controls[idAdd]) {
			return fmt.Errorf("missing user profile didn't offer read-only background services")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Use a synthetic ownership marker and a hidden window. Do not touch the
// installation, tray, UAC, service manager, or a live client profile.
func TestManagedConnectionInDesktop(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		owner := "home"
		a.startup = startupState{data: "test-data", lookup: func(data, name string) bool {
			return data == "test-data" && name == owner
		}}
		s := desktop.Snapshot{Revision: 100, Selected: owner, State: desktop.StateIdle,
			Profiles: []desktop.ProfileSummary{{Name: owner}, {Name: "home-2"}}}
		a.apply(s)
		label := func(id int) string { return textOf(a.controls[id], 64) }
		if !a.managed() || label(idConnect) != "打开托盘菜单" || !enabledNow(a.controls[idConnect]) ||
			!enabledNow(a.controls[idAdvanced]) || !enabledNow(a.controls[idStartup]) {
			return fmt.Errorf("managed home exposed a manual connection or setup action")
		}
		if err := capture(a, "desktop-managed"); err != nil {
			return err
		}
		a.command(idAdvanced, 0)
		if label(idStartup) != "开机自动连接，已开启" || !enabledNow(a.controls[idStartup]) || !enabledNow(a.controls[idImport]) || enabledNow(a.controls[idManual]) {
			return fmt.Errorf("managed settings lost the opt-out or import action")
		}
		for _, id := range []int{idSave, idRemove, idForwards, idConnect} {
			if enabledNow(a.controls[id]) {
				return fmt.Errorf("managed settings enabled conflicting action %d", id)
			}
		}
		if err := capture(a, "desktop-managed-settings"); err != nil {
			return err
		}
		a.goHome()
		a.working, a.workingText = true, updatingStartup
		a.render()
		if label(idStartup) != "正在更改…" || enabledNow(a.controls[idStartup]) || enabledNow(a.controls[idBack]) {
			return fmt.Errorf("pending change allows duplicate setup or navigation")
		}
		a.working, a.workingText = false, ""
		s.Selected = "home-2"
		s.Revision++
		a.apply(s)
		a.command(idAdvanced, 0)
		if a.managed() || label(idStartup) != "开机自动连接，已关闭" || !enabledNow(a.controls[idManual]) || !enabledNow(a.controls[idRemove]) {
			return fmt.Errorf("managed ownership leaked to another profile")
		}
		a.goHome()
		if label(idConnect) != "连接" || !enabledNow(a.controls[idConnect]) {
			return fmt.Errorf("manual connection unavailable")
		}
		// External setup just happened. A stale click must only update the
		// UI, never start either a foreground connection or a second tray.
		owner = s.Selected
		if !a.startupChanged() || label(idConnect) != "打开托盘菜单" || a.working {
			return fmt.Errorf("stale action missed newly managed ownership")
		}
		owner = ""
		dispatchWindow(a.hwnd, 0x1c, 1, 0)
		if a.managed() || label(idConnect) != "连接" {
			return fmt.Errorf("window activation did not restore the manual action")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

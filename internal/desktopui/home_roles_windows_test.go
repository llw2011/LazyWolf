//go:build windows

package desktopui

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"lazywolf/internal/desktop"
	"lazywolf/internal/localhostrole"
	"lazywolf/internal/rolemaintenance"
)

func TestHomeRetainedDataIsNotAnInstalledHost(t *testing.T) {
	v := localRoles{ready: true, Overview: rolemaintenance.Overview{
		Host:    rolemaintenance.Runtime{State: rolemaintenance.Absent},
		Relay:   rolemaintenance.Runtime{State: rolemaintenance.Absent},
		Console: localhostrole.Retained,
	}}
	if v.homeManager() || v.entry().action != homeNew {
		t.Fatal("a backup alone should not give the home a management button")
	}
	v.HostInstall.Installed = true
	if v.entry().action != homeComponents {
		t.Fatal("contradictory installation records still require review")
	}
}

func TestHiddenHomeRoleManagementWithoutEnrollment(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		// A legacy home can have a verified console without installer metadata.
		host := rolemaintenance.Overview{
			Host:     rolemaintenance.Runtime{State: rolemaintenance.Running},
			Embedded: rolemaintenance.Runtime{State: rolemaintenance.Running, Port: 9443},
			Relay:    rolemaintenance.Runtime{State: rolemaintenance.Absent},
			Console:  localhostrole.Running,
		}
		a.roles = localRoles{ready: true, Overview: host}
		a.render()
		visible := func(id int) bool {
			style, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[id], ^uintptr(15))
			return style&0x10000000 != 0
		}
		check := func(button string) error {
			if a.page != "home" || visible(idCode) || visible(idSubmit) || enabledNow(a.controls[idCode]) || enabledNow(a.controls[idSubmit]) {
				return fmt.Errorf("%s exposed enrollment", button)
			}
			if !visible(idHomeManager) || !enabledNow(a.controls[idHomeManager]) || textOf(a.controls[idHomeManager], 64) != button || visible(idCreateNetwork) {
				return fmt.Errorf("wrong home action for %s", button)
			}
			return nil
		}
		if err := check("管理家庭主机"); err != nil {
			return err
		}
		if a.primaryAction(0) != idHomeManager || !strings.Contains(a.roles.entry().detail, "内置中继") ||
			!visible(idUpdate) || !visible(idAdd) || textOf(a.controls[idAdd], 64) != "粘贴邀请" {
			return errors.New("local home lost management, updates or explicit join")
		}
		if err := capture(a, "home-host"); err != nil {
			return err
		}
		a.command(idAdd, 0)
		if a.page != "add" || !visible(idCode) || !visible(idSubmit) || visible(idHomeManager) {
			return errors.New("explicit join did not isolate the invitation form")
		}
		a.command(idBack, 0)
		if err := check("管理家庭主机"); err != nil {
			return err
		}
		a.roles.Host.State, a.roles.Console = rolemaintenance.Stopped, localhostrole.Stopped
		a.roles.Embedded.State = rolemaintenance.Stopped
		a.render()
		if err := check("管理家庭主机"); err != nil {
			return err
		}
		a.command(idHomeManager, 0)
		a.share.state = localhostrole.Stopped
		a.render()
		if a.page != "share" || !visible(idHostAction) || textOf(a.controls[idHostAction], 64) != "启动并打开管理" {
			return errors.New("stopped home offered a second installation")
		}
		a.command(idBack, 0)
		a.roles.Overview = host
		a.startup = startupState{data: "synthetic", lookup: func(string, string) bool { return false }}
		const name = "个人连接"
		s := desktop.Snapshot{Revision: 101, Selected: name, Profiles: []desktop.ProfileSummary{{Name: name}}, State: desktop.StateIdle}
		a.apply(s)
		if err := check("管理家庭主机"); err != nil {
			return err
		}
		if !visible(idConnect) || !visible(idProfiles) || a.snapshot.Selected != name || a.primaryAction(0) != idConnect {
			return errors.New("local management displaced saved connection")
		}
		if err := capture(a, "home-host-saved"); err != nil {
			return err
		}
		s.Revision++
		s.State, s.Active = desktop.StateConnected, name
		a.apply(s)
		if err := check("管理家庭主机"); err != nil {
			return err
		}
		// A manual standalone relay must not be mistaken for the embedded one.
		a.roles.Relay = rolemaintenance.Runtime{State: rolemaintenance.Running, ForegroundPID: 42}
		a.render()
		if err := check("管理本机组件"); err != nil {
			return err
		}
		a.roles.Host.State, a.roles.Embedded.State, a.roles.Console = rolemaintenance.Absent, rolemaintenance.Absent, localhostrole.Missing
		a.render()
		if err := check("查看本机组件"); err != nil {
			return err
		}
		a.command(idHomeManager, 0)
		if a.page != "roles" || a.snapshot.Active != name || visible(idCode) || visible(idSubmit) {
			return errors.New("component review lost the active connection")
		}
		a.command(idBack, 0)
		if a.page != "home" || a.snapshot.Active != name {
			return errors.New("component review did not return to the active connection")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

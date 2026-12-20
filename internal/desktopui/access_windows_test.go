//go:build windows

package desktopui

import (
	"errors"
	"testing"

	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
)

func TestDesktopAccessViewRefusalAndTransientFailure(t *testing.T) {
	a := &application{page: "home", snapshot: desktop.Snapshot{Selected: "one", State: desktop.StateIdle}}
	a.overlayAccess()
	cancelled := false
	a.access.pending = &accessRequest{cancel: func() { cancelled = true }}
	a.overlayAccess()
	if a.snapshot.State != checkingAccess || a.canConfigureStartup() {
		t.Fatal("idle enrollment exposed actions before the check finished")
	}
	a.snapshot.State = desktop.StateRevoked
	a.overlayAccess()
	if !cancelled || a.access.pending != nil || !a.needsAccessCheck() || a.canConfigureStartup() {
		t.Fatal("live refusal did not supersede an older foreground check")
	}
	a.access.unavailable = true
	a.overlayAccess()
	if a.snapshot.State != desktop.StateRevoked {
		t.Fatal("network error reopened a refused connection")
	}
	a.snapshot = desktop.Snapshot{Selected: "two", State: desktop.StateIdle}
	a.overlayAccess()
	if a.needsAccessCheck() || a.access.unavailable {
		t.Fatal("prior refusal migrated to a different profile")
	}
	a.access.unavailable = true
	a.overlayAccess()
	if a.snapshot.State != unknownAccess || stateText(a.snapshot.State) == stateText(desktop.StateRevoked) {
		t.Fatal("network failure and revocation need distinct states")
	}
}

func TestDesktopAccessWindowControls(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		p := desktop.ProfileSummary{Name: "one"}
		raw := desktop.Snapshot{Revision: 100, Selected: p.Name, State: desktop.StateRevoked, Profiles: []desktop.ProfileSummary{p}}
		a.apply(raw)
		if textOf(a.controls[idConnect], 64) != "重新核验" || !enabledNow(a.controls[idConnect]) ||
			!enabledNow(a.controls[idAdvanced]) || enabledNow(a.controls[idOpen]) {
			return errors.New("invalid actions on a refused enrollment")
		}
		if text, _ := a.profileSubtitle(p); text != "设备授权无效" {
			return errors.New("sidebar incorrectly offered to connect")
		}
		a.showSettings()
		if !enabledNow(a.controls[idRemove]) || enabledNow(a.controls[idStartup]) {
			return errors.New("refused manual enrollment cannot be removed or still enables startup")
		}
		a.goHome()
		a.startup = startupState{data: "test", name: p.Name}
		phase := "设备授权无效"
		a.startup.read = func() (clientsvc.DesktopView, error) {
			return clientsvc.DesktopView{Profile: a.backgroundID(), Phase: phase}, nil
		}
		raw.State = desktop.StateIdle
		a.apply(raw)
		if !a.managed() || a.snapshot.State != desktop.StateRevoked || textOf(a.controls[idConnect], 64) != "核验并连接" {
			return errors.New("service refusal was lost in the background overlay")
		}
		a.showSettings()
		if enabledNow(a.controls[idRemove]) || !enabledNow(a.controls[idStartup]) {
			return errors.New("user cannot disable managed mode before removing a refused connection")
		}
		a.goHome()
		a.access.unavailable = true
		a.apply(raw)
		if a.snapshot.State != desktop.StateRevoked {
			return errors.New("local state overrode the service refusal")
		}
		phase = "已连接"
		a.apply(raw)
		if a.snapshot.State != desktop.StateConnected || len(a.snapshot.Services) != 0 {
			return errors.New("empty grants must not revoke a device")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDesktopAccessShortcutWaitsForMatchingServiceInstance(t *testing.T) {
	a := &application{snapshot: desktop.Snapshot{Selected: "one", State: desktop.StateConnected}}
	a.startup = startupState{data: "test", name: "one", pid: 42}
	a.overlayAccess()
	cancelled := false
	a.access.pending = &accessRequest{cancel: func() { cancelled = true }}
	a.showAfterCheck("ssh")
	if a.access.pending.open != "ssh" {
		t.Fatal("shortcut was not deferred during verification")
	}
	a.startup.pid++
	a.overlayAccess()
	if !cancelled || a.access.pending != nil {
		t.Fatal("replacement instance inherited a stale shortcut")
	}
}

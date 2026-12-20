//go:build windows

package desktopui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/desktop"
	"lazywolf/internal/localhostrole"
	"lazywolf/internal/rolemaintenance"
)

func TestLocalRoleRequiresTwoAcknowledgements(t *testing.T) {
	for _, role := range []rolemaintenance.Role{rolemaintenance.Host, rolemaintenance.Relay, "Client"} {
		for cancel := 0; cancel <= 2; cancel++ {
			count := 0
			got := confirmRoleRemoval(role, func(title, body string) bool {
				count++
				if !strings.Contains(title, role.Label()) || count == 2 && !strings.Contains(body, "备份") {
					t.Fatal("unclear prompt", title, body)
				}
				return count != cancel
			})
			want := 2
			if cancel == 1 {
				want = 1
			}
			if role == "Client" {
				want = 0
			}
			if count != want || got != (want == 2 && cancel == 0) {
				t.Errorf("%s cancel=%d got=%t count=%d", role, cancel, got, count)
			}
		}
	}
}

func TestLocalRolesAreSeparateFromSharing(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.render()
		if !enabledNow(a.controls[idLocalRoles]) || !enabledNow(a.controls[idShare]) {
			return errors.New("wrong first use choices")
		}
		a.command(idLocalRoles, 0)
		if a.page != "roles" || !enabledNow(a.controls[idCreateNetwork]) || enabledNow(a.controls[idRemoveHost]) || enabledNow(a.controls[idRemoveRelay]) {
			return errors.New("uninstalled roles should have no uninstall action")
		}
		a.command(idCreateNetwork, 0)
		a.share.state = localhostrole.Retained
		a.share.online = true
		a.share.downloadFailed = true
		a.render()
		if a.page != "share" || textOf(a.controls[idHostAction], 64) != "重新检测" || enabledNow(a.controls[idHostFile]) {
			return errors.New("uninstall exposed silent restore")
		}
		a.command(idBack, 0)
		if a.page != "roles" {
			return errors.New("lost component page")
		}
		a.command(idBack, 0)
		a.apply(desktop.Snapshot{Revision: 101, Selected: "home", Active: "home", State: desktop.StateConnected, Profiles: []desktop.ProfileSummary{{Name: "home"}}})
		a.command(idCreateNetwork, 0)
		if a.page != "home" || !enabledNow(a.controls[idShare]) || enabledNow(a.controls[idCreateNetwork]) {
			return errors.New("joined home cannot offer a second server")
		}
		a.command(idAdvanced, 0)
		a.command(idLocalRoles, 0)
		if a.page != "roles" || a.primaryAction(0) != idRolesRefresh {
			return errors.New("local role management unavailable from settings")
		}
		a.roles.RelayInstall = rolemaintenance.Info{Role: rolemaintenance.Relay, Installed: true, Problem: "未核实"}
		a.render()
		if enabledNow(a.controls[idRemoveRelay]) {
			return errors.New("unverified role enabled")
		}
		a.command(idRolesRefresh, 0)
		if a.roles.RelayInstall.Installed {
			return errors.New("stale relay after refresh")
		}
		if err := capture(a, "local-roles"); err != nil {
			return err
		}
		// Legacy registrations have no setup metadata but can still
		// provide a verified local console and an embedded relay.
		a.roles.Overview = rolemaintenance.Overview{
			HostInstall: rolemaintenance.Info{Role: rolemaintenance.Host, Installed: true, Problem: "未核实"},
			Host:        rolemaintenance.Runtime{State: rolemaintenance.Running, Version: "0.1.69"},
			Embedded:    rolemaintenance.Runtime{State: rolemaintenance.Running, Port: 9443},
			Relay:       rolemaintenance.Runtime{State: rolemaintenance.Absent},
			Console:     localhostrole.Running,
		}
		a.render()
		if !enabledNow(a.controls[idCreateNetwork]) || !enabledNow(a.controls[idRelaySettings]) ||
			enabledNow(a.controls[idRemoveHost]) || enabledNow(a.controls[idRemoveRelay]) ||
			a.roles.detail(1, a.roles.Embedded) != "已启用 · TCP 9443" ||
			!strings.Contains(a.roles.detail(2, a.roles.Relay), "已有内置中继") {
			return errors.New("embedded relay or legacy host misclassified")
		}
		if err := capture(a, "local-roles-embedded"); err != nil {
			return err
		}
		a.roles.Console = localhostrole.Incomplete
		a.roles.Relay = rolemaintenance.Runtime{State: rolemaintenance.Running, ForegroundPID: 101}
		a.render()
		if enabledNow(a.controls[idCreateNetwork]) || enabledNow(a.controls[idRelaySettings]) ||
			!strings.Contains(a.roles.detail(2, a.roles.Relay), "手动启动") {
			return errors.New("runtime evidence allowed management")
		}
		a.command(idBack, 0)
		if a.page != "settings" || a.snapshot.Active != "home" {
			return errors.New("local role controls changed the joined connection")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLocalRolesEventsReplaceStaleSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	queue := make(chan struct{}, 1)
	events := make(chan func(), 1)
	released := make(chan struct{})
	watch := func(ctx context.Context, changed func()) error {
		defer close(released)
		events <- changed
		changed()
		<-ctx.Done()
		return ctx.Err()
	}
	reads := 0
	var notify func()
	read := func(context.Context) rolemaintenance.Overview {
		reads++
		if reads == 1 {
			notify = <-events
			notify()
			notify()
		}
		return rolemaintenance.Overview{Host: rolemaintenance.Runtime{Port: uint16(reads)}}
	}
	var seen []uint16
	monitorRoles(ctx, queue, watch, read, func(v rolemaintenance.Overview) {
		seen = append(seen, v.Host.Port)
		if len(seen) == 1 {
			notify()
			return
		}
		cancel()
	})
	if len(seen) != 2 || seen[0] != 2 || seen[1] != 3 {
		t.Fatal("unexpected snapshots", seen)
	}
	select {
	case <-released:
	default:
		t.Fatal("leaked service subscription")
	}
}

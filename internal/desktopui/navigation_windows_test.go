//go:build windows

package desktopui

import (
	"context"
	"errors"
	"strings"
	"testing"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/desktop"
	"lazywolf/internal/hostsetup"
	"lazywolf/internal/localhostrole"
)

func TestFirstUseAndConnectedSettings(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.dark = false
		a.graphics()
		a.syncChildThemes()
		a.render()
		if textOf(a.controls[idAdd], 64) != "粘贴邀请" || enabledNow(a.controls[idSubmit]) || !enabledNow(a.controls[idCreateNetwork]) || !enabledNow(a.controls[idShare]) {
			return errors.New("invitation required only to join")
		}
		if err := capture(a, "start"); err != nil {
			return err
		}
		a.command(idCreateNetwork, 0)
		want := "选择安装包"
		if hostsetup.CanDownload() {
			want = "安装家庭主机"
		}
		if a.page != "share" || !enabledNow(a.controls[idHostAction]) || textOf(a.controls[idHostAction], 64) != want {
			return errors.New("missing local install guidance")
		}
		if err := capture(a, "share"); err != nil {
			return err
		}
		a.share.state = localhostrole.Stopped
		a.render()
		if textOf(a.controls[idHostAction], 64) != "启动并打开管理" {
			return errors.New("cannot start installed host")
		}
		if err := capture(a, "share-stopped"); err != nil {
			return err
		}
		a.share.state = localhostrole.Running
		a.render()
		if textOf(a.controls[idHostAction], 64) != "打开懒狼管理" {
			return errors.New("cannot reach installed console")
		}
		if err := capture(a, "share-ready"); err != nil {
			return err
		}
		a.command(idBack, 0)
		a.command(idAdd, 0)
		if a.page != "add" || !enabledNow(a.controls[idCode]) || textOf(a.controls[idSubmit], 64) != "粘贴邀请" {
			return errors.New("explicit join did not expose invitation")
		}
		setText(a.controls[idCode], "invalid")
		a.command(idCode, 0x300)
		if _, color := a.inviteFeedback(""); color != a.kumo.textWarning || enabledNow(a.controls[idSubmit]) {
			return errors.New("bad invitation had no feedback")
		}
		code, err := claimuri.Build("https://192.0.2.10:7660/claim/"+strings.Repeat("A", claimuri.TokenLen), strings.Repeat("a", claimuri.SPKILen))
		if err != nil {
			return err
		}
		setText(a.controls[idCode], code)
		a.command(idCode, 0x300)
		mask, _, _ := sendMessage.Call(a.controls[idCode], 0xd2, 0, 0) // EM_GETPASSWORDCHAR
		if mask == 0 || !enabledNow(a.controls[idSubmit]) || textOf(a.controls[idSubmit], 64) != submitLabel {
			return errors.New("invitation must stay masked while showing the confirmation action")
		}
		if err := capture(a, "pasted"); err != nil {
			return err
		}
		a.command(idClearInvite, 0)
		if textOf(a.controls[idCode], 16384) != "" || enabledNow(a.controls[idClearInvite]) {
			return errors.New("invitation survived reset")
		}
		a.command(idBack, 0)
		const name = "书房电脑"
		a.startup = startupState{data: "synthetic", lookup: func(string, string) bool { return false }}
		s := desktop.Snapshot{Revision: 101, Selected: name, Active: name, Profiles: []desktop.ProfileSummary{{Name: name}}, State: desktop.StateConnected}
		a.apply(s)
		if err := capture(a, "waiting"); err != nil {
			return err
		}
		s.Revision++
		s.Services = []desktop.Service{{ID: "shelf", Name: "书架", Kind: "http", Protocol: "tcp", LocalAddress: "127.0.0.1:49177"}}
		a.apply(s)
		if !enabledNow(a.controls[idStartup]) || !enabledNow(a.controls[idOpen]) {
			return errors.New("cannot set automatic startup while connected")
		}
		if err := capture(a, "connected"); err != nil {
			return err
		}
		a.command(idAdvanced, 0)
		if a.page != "settings" || enabledNow(a.controls[idManual]) || enabledNow(a.controls[idImport]) || enabledNow(a.controls[idRemove]) || !enabledNow(a.controls[idPurpose]) {
			return errors.New("connected settings changed ownership or blocked purpose")
		}
		if err := capture(a, "settings"); err != nil {
			return err
		}
		a.command(idBack, 0)
		s.Revision++
		s.State = desktop.StateReconnecting
		a.apply(s)
		if enabledNow(a.controls[idStartup]) {
			return errors.New("cannot switch during reconnect")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestStartupHandoff(t *testing.T) {
	fail := errors.New("failure")
	for _, tc := range []struct {
		stop, setup, restore error
		owned                bool
		want                 string
	}{
		{nil, nil, nil, true, "stop/setup/"},
		{fail, nil, nil, false, "stop/"},
		{nil, context.Canceled, nil, false, "stop/setup/check/restore/"},
		{nil, fail, fail, false, "stop/setup/check/restore/"},
		{nil, fail, nil, true, "stop/setup/check/"},
	} {
		got := ""
		op := func(s string, err error) func() error { return func() error { got += s + "/"; return err } }
		err := handoffStartup(t.Context(), op("stop", tc.stop), op("setup", tc.setup), func() bool { got += "check/"; return tc.owned }, op("restore", tc.restore))
		if got != tc.want || (err == nil) != (tc.stop == nil && tc.setup == nil) || errors.Is(err, context.Canceled) {
			t.Errorf("handoff: %q, want %q, error %v", got, tc.want, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	if err := handoffStartup(ctx, func() error { cancel(); return nil }, nil, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("closing window continued setup: %v", err)
	}
}

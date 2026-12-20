//go:build windows

package desktopui

import (
	"context"
	"errors"
	"testing"

	"lazywolf/internal/hostsetup"
	"lazywolf/internal/localhostrole"
)

func TestShareActionsRecheckAndWait(t *testing.T) {
	for _, tc := range []struct {
		name           string
		intent, actual localhostrole.State
		want           string
		fail, expected error
	}{
		{"install", localhostrole.Missing, localhostrole.Missing, "inspect install ready", nil, nil},
		{"no silent restore", localhostrole.Retained, localhostrole.Retained, "inspect", hostsetup.ErrChanged, hostsetup.ErrChanged},
		{"unexpected restore", localhostrole.Missing, localhostrole.Retained, "inspect", nil, hostsetup.ErrChanged},
		{"start", localhostrole.Stopped, localhostrole.Stopped, "inspect start ready", nil, nil},
		{"manage", localhostrole.Running, localhostrole.Running, "inspect ready", nil, nil},
		{"lost install", localhostrole.Running, localhostrole.Missing, "inspect", nil, hostsetup.ErrChanged},
		{"already installed", localhostrole.Missing, localhostrole.Stopped, "inspect", nil, hostsetup.ErrChanged},
		{"port busy", localhostrole.PortBusy, localhostrole.PortBusy, "inspect", nil, hostsetup.ErrChanged},
		{"unexpected", localhostrole.Incomplete, localhostrole.Incomplete, "inspect", nil, hostsetup.ErrChanged},
		{"denied", localhostrole.Unavailable, localhostrole.Unavailable, "inspect", nil, hostsetup.ErrChanged},
		{"start refused", localhostrole.Stopped, localhostrole.Stopped, "inspect start", localhostrole.ErrCanceled, localhostrole.ErrCanceled},
		{"invalid installer", localhostrole.Missing, localhostrole.Missing, "inspect install", hostsetup.ErrVerify, hostsetup.ErrVerify},
		{"wrong owner", localhostrole.Running, localhostrole.Running, "inspect ready", hostsetup.ErrChanged, errHostReady},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log string
			ops := hostActions{
				inspect: func(context.Context) localhostrole.State { log += "inspect"; return tc.actual },
				start:   func(context.Context, uintptr) error { log += " start"; return tc.fail },
				install: func(_ context.Context, _ uintptr, intent localhostrole.State, file string, _ hostsetup.Progress) error {
					if file != "package" || intent != tc.intent {
						t.Fatal(file)
					}
					log += " install"
					return tc.fail
				},
				ready: func(context.Context) error { log += " ready"; return tc.fail },
			}
			err := ops.run(context.Background(), 0, tc.intent, "package", nil)
			if log != tc.want || !errors.Is(err, tc.expected) {
				t.Fatal(log, err)
			}
		})
	}
}

func TestShareInstallHandoff(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.command(idCreateNetwork, 0)
		a.share.online = true
		var order string
		state := localhostrole.Missing
		ops := hostActions{
			inspect: func(context.Context) localhostrole.State { return state },
			install: func(ctx context.Context, _ uintptr, _ localhostrole.State, _ string, progress hostsetup.Progress) error {
				progress(hostsetup.Downloading, 50)
				progress(hostsetup.Verifying, 100)
				if err := ctx.Err(); err != nil {
					return err
				}
				order += "install "
				progress(hostsetup.Confirming, 100)
				progress(hostsetup.Installing, 100)
				state = localhostrole.Running
				return nil
			},
			ready: func(context.Context) error { order += "ready "; return nil },
			open:  func(uintptr) error { order += "open"; return nil },
		}
		a.performHostAction(false, ops)
		a.command(idBack, 0)
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if order != "" || a.share.state != localhostrole.Missing || a.notice != "已取消下载" {
			return errors.New("canceled download reached setup or browser")
		}
		a.performHostAction(false, ops)
		a.performHostAction(false, ops)
		if err := finishHiddenWork(a); err != nil {
			return err
		}
		if order != "install ready open" || a.share.state != localhostrole.Running ||
			textOf(a.controls[idHostAction], 64) != "打开懒狼管理" || textOf(a.controls[idBack], 64) != "‹ 返回" {
			return errors.New("wrong handoff to running host: " + order)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestShareFeedbackAndDownloadCancel(t *testing.T) {
	for _, tc := range []struct {
		state  localhostrole.State
		online bool
		want   string
	}{
		{localhostrole.Missing, true, "安装家庭主机"},
		{localhostrole.Missing, false, "选择安装包"},
		{localhostrole.Retained, true, "重新检测"},
		{localhostrole.Retained, false, "重新检测"},
		{localhostrole.Stopped, false, "启动并打开管理"},
		{localhostrole.Running, false, "打开懒狼管理"},
		{localhostrole.Starting, true, "重新检测"},
		{localhostrole.PortBusy, true, "重新检测"},
		{localhostrole.UDPBusy, true, "重新检测"},
		{localhostrole.Incomplete, true, "重新检测"},
		{localhostrole.Unavailable, true, "重新检测"},
	} {
		c := shareView{state: tc.state, online: tc.online}.content()
		if c.button != tc.want || c.status == "" || c.detail == "" {
			t.Fatalf("%+v", c)
		}
	}
	err := run(t.TempDir(), true, func(a *application) error {
		a.dark = false
		a.graphics()
		a.syncChildThemes()
		a.command(idCreateNetwork, 0)
		a.share.online = true
		a.render()
		if enabledNow(a.controls[idHostFile]) {
			return errors.New("unnecessary file chooser on first visit")
		}
		if err := capture(a, "share-install"); err != nil {
			return err
		}
		a.share.state = localhostrole.Retained
		a.render()
		if err := capture(a, "host-removed"); err != nil {
			return err
		}
		a.share.state = localhostrole.Missing
		a.share.downloadFailed = true
		a.setNotice(hostsetup.ErrDownload.Error())
		a.render()
		if !enabledNow(a.controls[idHostFile]) {
			return errors.New("no offline fallback")
		}
		if err := capture(a, "share-offline"); err != nil {
			return err
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a.setNotice("")
		a.working = true
		a.share.cancel = cancel
		a.share.pending = "正在准备安装…"
		a.share.percent = 43
		a.render()
		if enabledNow(a.controls[idHostAction]) || enabledNow(a.controls[idHostFile]) || !enabledNow(a.controls[idBack]) ||
			textOf(a.controls[idBack], 64) != "取消下载" || textOf(a.controls[idHostAction], 64) != "正在下载 43%" {
			return errors.New("wrong progress or double install possible")
		}
		if err := capture(a, "share-progress"); err != nil {
			return err
		}
		a.command(idBack, 0)
		if ctx.Err() == nil || a.share.canCancel() || a.page != "share" || enabledNow(a.controls[idBack]) {
			return errors.New("cancel did not wait for download to stop")
		}
		a.working = false
		a.share = shareView{}
		a.render()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

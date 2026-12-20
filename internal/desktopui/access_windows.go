//go:build windows

package desktopui

import (
	"context"
	"errors"
	"time"

	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
)

const (
	checkingAccess = "checking-access"
	unknownAccess  = "unknown-access"
)

// The UI owns a single check for the selected enrollment. The service can
// independently report a refusal, including when the user profile is absent.
type accessView struct {
	name, managedID string
	active          string
	pid             uint32
	pending         *accessRequest
	unavailable     bool
	missing         bool
	refused         bool
	serviceRefused  bool
}

type accessRequest struct {
	cancel context.CancelFunc
	open   string
}

func (v *accessView) reset(name, managedID, active string, pid uint32) {
	if v.pending != nil {
		v.pending.cancel()
	}
	*v = accessView{name: name, managedID: managedID, active: active, pid: pid}
}

func (a *application) overlayAccess() {
	v, s := &a.access, &a.snapshot
	id := ""
	if a.managed() {
		id = a.backgroundID()
	}
	refused := s.State == desktop.StateRevoked
	if v.name != s.Selected || v.managedID != id || v.active != s.Active || v.pid != a.startup.pid || refused && !v.refused {
		v.reset(s.Selected, id, s.Active, a.startup.pid)
	}
	if v.serviceRefused {
		s.State, s.Services = desktop.StateRevoked, nil
		refused = true
	}
	v.refused = refused
	if id == "" && s.Active == "" && !s.Busy && (s.State == desktop.StateIdle || s.State == desktop.StateError) {
		switch {
		case v.pending != nil:
			s.State = checkingAccess
		case v.unavailable:
			s.State = unknownAccess
		}
	}
}

func (a *application) checkAccess() {
	// An explicit restore (tray or WM_SIZE) also consumes WM_ACTIVATEAPP for
	// this foreground entry. A still-running check is shared by all three.
	a.wasInactive = false
	if a.hidden || a.closing || a.working || a.disconnecting || a.snapshot.Busy ||
		a.snapshot.Selected == "" || a.access.pending != nil {
		return
	}
	a.apply(a.controller.Snapshot())
	v := &a.access
	name, id, pid := v.name, v.managedID, v.pid
	if id != "" && (pid == 0 || v.refused) {
		// A stopped service must stay stopped until the user asks to connect.
		// A similarly named user profile cannot speak for the machine vault.
		return
	}
	ctx, cancel := context.WithCancel(a.ctx)
	req := &accessRequest{cancel: cancel}
	v.pending = req
	v.unavailable = false
	if id == "" {
		a.overlayAccess()
	}
	a.render()
	go func() {
		defer cancel()
		var err error
		if id == "" {
			err = a.controller.RecheckAccess(ctx, name)
		} else {
			check, stop := context.WithTimeout(ctx, 10*time.Second)
			defer stop()
			err = clientsvc.RecheckDevice(check, id, pid)
		}
		a.post(func() {
			if a.closing || v.pending != req {
				return
			}
			v.pending = nil
			v.missing = id == "" && (errors.Is(err, desktop.ErrSecrets) || errors.Is(err, desktop.ErrProfile))
			v.unavailable = id == "" && errors.Is(err, desktop.ErrCatalog)
			v.serviceRefused = id != "" && errors.Is(err, devicecatalog.ErrDeviceUnauthorized)
			if req.open != "" && err != nil && !v.serviceRefused {
				a.setNotice("未能核验授权，请稍后重新选择应用。")
			}
			a.apply(a.controller.Snapshot())
			if req.open != "" && err == nil && !a.minimized && a.managed() && a.backgroundID() == id && a.startup.pid == pid &&
				a.snapshot.State == desktop.StateConnected && !a.working && !a.disconnecting {
				a.showSSH(req.open)
			}
		})
	}()
}

// A tray shortcut may arrive in the same message that restores the window.
// Re-resolve its ID against the refreshed list before opening any dialog.
func (a *application) showAfterCheck(id string) {
	if req := a.access.pending; req != nil && a.managed() {
		req.open = id
		return
	}
	a.setNotice("应用已更新，请重新选择")
	a.render()
}

func (a *application) retryBackgroundAccess() {
	if !a.managed() || a.startup.pid != 0 || a.startup.read == nil || a.snapshot.State != desktop.StateRevoked {
		return
	}
	id, read := a.backgroundID(), a.startup.read
	a.work("正在核验并连接…", func() error {
		v, err := read()
		if err != nil || v.Profile != id || v.PID != 0 || backgroundState(v.Phase) != desktop.StateRevoked {
			return errors.New("开机连接已变化，请重新确认")
		}
		if err := clientsvc.Start(); err != nil {
			return errors.New("未能启动开机连接，请稍后再试")
		}
		return nil
	}, nil)
}

func (a *application) needsAccessCheck() bool {
	return a.snapshot.State == unknownAccess || a.snapshot.State == desktop.StateRevoked
}

func (a *application) accessHint() (string, string) {
	switch a.snapshot.State {
	case checkingAccess:
		return "正在核验设备授权…", ""
	case unknownAccess:
		return "暂时无法核验授权", "请检查网络后重试。已保存的连接仍在。"
	}
	switch {
	case a.access.unavailable:
		return "上次核验未获授权", "暂时无法联系服务器，请检查网络后重试。"
	case a.access.missing:
		return "请使用原 Windows 账户核验", "可在「连接设置」中管理这条记录。"
	case a.managed():
		return "请联系管理员确认授权", "要移除连接，请在「连接设置」中先关闭开机连接。"
	default:
		return "请联系管理员确认授权", "可在「连接设置」中移除旧连接，再接受新邀请。"
	}
}

//go:build windows

// Package clienttray owns the interactive user's notification icon. Only
// explicit menu selections may change the background client's state.
package clienttray

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
)

type action uint32

const (
	refresh action = iota + 1
	details
	connect
	disconnect
	reconnect
	exitTray
	openDesktop
	firstShortcut
)

type service struct {
	query                func() (svc.State, error)
	statusText           func() string
	start, stop, restart func() error
	current              func() (clientsvc.DesktopView, error)
	openMain             func() error
	launch               func(desktop.Service) error
}

type snapshot struct {
	state     svc.State
	label     string
	shortcuts []shortcut
}

// An active Windows service can still be negotiating a connection. Do not
// report a successful handshake just because the process is running.
func serviceSnapshot(state svc.State, err error) snapshot {
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return snapshot{label: "未安装后台服务"}
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return snapshot{label: "无权查看后台服务"}
	case err != nil:
		return snapshot{label: "暂时无法获取状态"}
	}
	s := snapshot{state: state}
	switch state {
	case svc.Running:
		s.label = "后台运行中"
	case svc.Stopped:
		s.label = "未连接"
	case svc.StartPending, svc.ContinuePending:
		s.label = "正在连接…"
	case svc.StopPending:
		s.label = "正在断开…"
	case svc.PausePending:
		s.label = "正在暂停…"
	case svc.Paused:
		s.label = "已暂停"
	default:
		s.label = "暂时无法获取状态"
	}
	return s
}

func (a action) progress() string {
	switch a {
	case connect:
		return "正在连接…"
	case disconnect:
		return "正在断开…"
	case reconnect:
		return "正在重新连接…"
	case details:
		return "正在查看状态…"
	case openDesktop:
		return "正在打开懒狼…"
	}
	if a.isShortcut() {
		return "正在打开应用…"
	}
	return ""
}

type menuItem struct {
	id      action
	label   string
	enabled bool
}

func menu(s snapshot, busy action) []menuItem {
	label := s.label
	if progress := busy.progress(); progress != "" {
		label = progress
	}
	idle := busy == 0
	items := []menuItem{
		{0, "懒狼 · " + label, false},
		{openDesktop, "打开主窗口", idle},
	}
	if s.state == svc.Running && s.label == "已连接" && len(s.shortcuts) > 0 {
		items = append(items, menuItem{})
		for i, shortcut := range s.shortcuts {
			items = append(items, menuItem{firstShortcut + action(i), shortcut.label, idle})
		}
	}
	items = append(items, menuItem{}, menuItem{details, "查看状态", idle})
	if s.label == "设备授权无效" {
		items = append(items, menuItem{connect, "重新核验并连接", idle && s.state == svc.Stopped})
	} else if s.state == svc.Running || s.state == svc.Paused || s.state == svc.StopPending {
		items = append(items,
			menuItem{disconnect, "断开连接", idle && s.state != svc.StopPending},
			menuItem{reconnect, "重新连接", idle && s.state != svc.StopPending})
	} else {
		items = append(items, menuItem{connect, "连接", idle && s.state == svc.Stopped})
	}
	return append(items, menuItem{}, menuItem{exitTray, "退出托盘", true})
}

type result struct {
	snapshot
	message string
}

// run is called on a background goroutine, never on the message loop.
// Exiting the tray has no corresponding service operation.
func (s service) run(a action) result {
	var err error
	switch a {
	case connect:
		err = s.start()
	case disconnect:
		err = s.stop()
	case reconnect:
		err = s.restart()
	case details, refresh:
	default:
		return result{}
	}
	out := result{snapshot: serviceSnapshot(s.query())}
	if out.state == svc.Running {
		// Only the service's user-facing phases belong on the system
		// taskbar. Never copy arbitrary file or error text into shell UI.
		switch phase := s.statusText(); phase {
		case "正在连接", "已连接", "等待网络", "正在重新连接", "正在断开", "已断开", "连接失败", "服务不可用", "设备授权无效":
			out.label = phase
		}
		if out.label == "已连接" && s.current != nil {
			if view, err := s.current(); err == nil {
				out.shortcuts = serviceShortcuts(view)
			}
		}
	} else if out.state == svc.Stopped {
		switch s.statusText() {
		case "连接失败":
			out.label = "连接失败"
		case "设备授权无效":
			out.label = "设备授权无效"
		}
	}
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		out.message = "当前账户没有权限操作懒狼后台服务。"
	case out.label == "设备授权无效" && a != refresh:
		out.message = "设备授权无效，请联系管理员。可在主窗口重新核验或移除连接。"
	case err != nil:
		out.message = "操作未完成，请查看连接状态后重试。"
	case a == details:
		out.message = out.label
	}
	return out
}

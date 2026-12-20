//go:build windows

package desktopui

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"lazywolf/internal/hostsetup"
	"lazywolf/internal/localhostrole"
)

type shareView struct {
	state            localhostrole.State
	checking, online bool
	downloadFailed   bool
	probe            uint64
	pending          string
	cancel           context.CancelFunc
	percent          int
}

type shareContent struct {
	status, detail, button string
}

func (s shareView) canCancel() bool { return s.cancel != nil && s.percent >= 0 }

func (s shareView) offerLocal() bool {
	return s.online && s.downloadFailed && !s.checking && s.pending == "" &&
		s.state == localhostrole.Missing
}

func (s shareView) content() shareContent {
	switch {
	case s.checking:
		return shareContent{"正在检查这台电脑…", "", "检查中…"}
	case s.canCancel():
		return shareContent{"正在下载家庭主机", "", fmt.Sprintf("正在下载 %d%%", s.percent)}
	case s.pending != "":
		detail := "完成后将自动打开管理页面。"
		if s.cancel == nil {
			detail = ""
		}
		return shareContent{s.pending, detail, "请稍候…"}
	}
	switch s.state {
	case localhostrole.Missing:
		if !s.online {
			return shareContent{"尚未安装家庭主机", "请选择官网的 " + hostsetup.Filename + "。", "选择安装包"}
		}
		return shareContent{"尚未安装家庭主机", "官网下载，安装时需管理员确认。", "安装家庭主机"}
	case localhostrole.Retained:
		return shareContent{"家庭主机已卸载", "如需重新建网，请单独运行安装向导。", "重新检测"}
	case localhostrole.Stopped:
		return shareContent{"家庭主机已停止", "启动后将自动打开管理页面。", "启动并打开管理"}
	case localhostrole.Starting:
		return shareContent{"家庭主机正在切换状态", "请稍等片刻，再检查一次。", "重新检测"}
	case localhostrole.Running:
		return shareContent{"家庭主机运行中", "在管理页添加应用，选择允许访问的设备。", "打开懒狼管理"}
	case localhostrole.PortBusy:
		return shareContent{"管理端口已被占用", "请检查占用 TCP 7660 的程序。", "重新检测"}
	case localhostrole.UDPBusy:
		return shareContent{"家庭主机端口已被占用", "请检查占用 UDP 51888 的程序。", "重新检测"}
	case localhostrole.Incomplete:
		return shareContent{"无法确认家庭主机安装状态", "请用原安装包检查「提供家里的应用」。", "重新检测"}
	default:
		return shareContent{"暂时无法检查家庭主机", "请重试，或请管理员检查本机服务。", "重新检测"}
	}
}

func (a *application) showShare() {
	setText(a.controls[idCode], "")
	a.page = "share"
	a.share = shareView{online: hostsetup.CanDownload(), probe: a.share.probe + 1}
	a.setNotice("")
	if a.hidden { // Native tests never inspect the developer's installation.
		a.share.state = localhostrole.Missing
		a.render()
		return
	}
	a.refreshShare(false)
}

func (a *application) refreshShare(background bool) {
	if a.working || a.share.checking || a.page != "share" || a.closing || a.hidden {
		return
	}
	a.share.checking = !background
	a.share.probe++
	probe, ctx := a.share.probe, a.ctx
	if !background {
		a.render()
	}
	go func() {
		state := localhostrole.Inspect(ctx)
		if state == localhostrole.Starting {
			_ = localhostrole.Ready(ctx)
			state = localhostrole.Inspect(ctx)
		}
		a.post(func() {
			if a.closing || a.working || a.page != "share" || probe != a.share.probe {
				return
			}
			if a.share.state != state {
				a.setNotice("")
			}
			a.share.state, a.share.checking = state, false
			a.render()
			if !background {
				a.focus(idHostAction)
			}
		})
	}()
}

func (a *application) cancelShare() {
	if a.share.canCancel() {
		a.share.cancel()
		a.share.cancel = nil
		a.share.percent = -1
		a.share.pending = "正在取消下载…"
	} else {
		a.setNotice("请等当前操作结束后再关闭窗口")
	}
	a.render()
}

// The button a user pressed limits the work we may do. A stale “open” or
// “start” action can never silently turn into an installation.
type hostActions struct {
	inspect func(context.Context) localhostrole.State
	start   func(context.Context, uintptr) error
	install func(context.Context, uintptr, localhostrole.State, string, hostsetup.Progress) error
	ready   func(context.Context) error
	open    func(uintptr) error
}

var (
	errHostStart = errors.New("未能启动家庭主机，请检查管理员权限后重试")
	errHostReady = errors.New("家庭主机尚未就绪，请稍后重试")
)

func (ops hostActions) run(ctx context.Context, hwnd uintptr, intent localhostrole.State, file string, progress hostsetup.Progress) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state := ops.inspect(ctx)
	if state != intent {
		return hostsetup.ErrChanged
	}
	switch state {
	case localhostrole.Missing:
		if err := ops.install(ctx, hwnd, intent, file, progress); err != nil {
			return err
		}
	case localhostrole.Stopped:
		if err := ops.start(ctx, hwnd); err != nil {
			if errors.Is(err, localhostrole.ErrCanceled) {
				return localhostrole.ErrCanceled
			}
			return errHostStart
		}
	case localhostrole.Running:
	default:
		return hostsetup.ErrChanged
	}
	if err := ops.ready(ctx); err != nil {
		return errHostReady
	}
	return ctx.Err()
}

func (a *application) openHostAction(local bool) {
	if a.hidden {
		return
	}
	a.performHostAction(local, hostActions{
		inspect: localhostrole.Inspect, start: localhostrole.Start, install: hostsetup.Install, ready: localhostrole.Ready,
		open: func(hwnd uintptr) error {
			target, _ := windows.UTF16PtrFromString(localhostrole.ConsoleURL)
			return windows.ShellExecute(windows.Handle(hwnd), nil, target, nil, nil, windows.SW_NORMAL)
		},
	})
}

func (a *application) performHostAction(local bool, ops hostActions) {
	if a.page != "share" || a.working || a.closing || a.share.checking || (local && !a.share.offerLocal()) {
		return
	}
	intent, hwnd := a.share.state, a.hwnd
	var file string
	switch intent {
	case localhostrole.Missing:
		if local || !a.share.online {
			var err error
			file, err = pickFile(hwnd, "选择懒狼安装包", hostsetup.Filename, hostsetup.Filename)
			if err != nil || file == "" {
				if err != nil {
					a.setNotice("无法选择安装包，请重试")
					a.render()
				}
				return
			}
			if a.closing || a.page != "share" || a.working {
				return
			}
		}
		a.share.pending = "正在准备安装…"
	case localhostrole.Stopped:
		a.share.pending = "正在启动家庭主机…"
	case localhostrole.Running:
		a.share.pending = "正在检查家庭主机…"
	default:
		a.refreshShare(false)
		return
	}
	a.share.probe++
	ctx, cancel := context.WithCancel(a.ctx)
	a.share.cancel, a.share.percent = cancel, -1
	if intent == localhostrole.Missing && file == "" {
		a.share.percent = 0
	}
	progress := func(phase hostsetup.Phase, percent int) {
		// The UI must stop offering cancel before the worker can ask for UAC.
		var handedOff chan struct{}
		if phase == hostsetup.Verifying {
			handedOff = make(chan struct{})
		}
		a.post(func() {
			if handedOff != nil {
				defer close(handedOff)
			}
			if a.closing || a.page != "share" || ctx.Err() != nil || !a.working {
				return
			}
			if phase == hostsetup.Downloading {
				a.share.percent = percent
				setText(a.controls[idHostAction], a.share.content().button)
				invalidateRect.Call(a.hwnd, 0, 0)
				return
			}
			a.share.percent = -1
			switch phase {
			case hostsetup.Verifying:
				a.share.pending = "正在校验安装包…"
			case hostsetup.Confirming:
				a.share.pending = "请确认 Windows 管理员提示"
			case hostsetup.Installing:
				a.share.pending = "正在安装家庭主机…"
			}
			a.render()
		})
		if handedOff != nil {
			select {
			case <-handedOff:
			case <-ctx.Done():
			}
		}
	}
	var state localhostrole.State
	a.workResult(a.share.pending, func() error {
		err := ops.run(ctx, hwnd, intent, file, progress)
		state = ops.inspect(a.ctx)
		return err
	}, func(err error) {
		defer cancel()
		a.share.pending, a.share.cancel, a.share.state = "", nil, state
		if a.page != "share" {
			return
		}
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			a.toast("已取消下载")
		case err != nil:
			if errors.Is(err, hostsetup.ErrDownload) || errors.Is(err, hostsetup.ErrVerify) {
				a.share.downloadFailed = true
			}
			a.setNotice(err.Error())
		case state != localhostrole.Running:
			a.setNotice(errHostReady.Error())
		default:
			if ops.open(hwnd) != nil {
				a.setNotice("无法打开浏览器，请从开始菜单打开「懒狼管理」")
			} else {
				a.toast("已在浏览器中打开懒狼管理")
			}
		}
	})
}

func (a *application) shareActionY() int32 { return min(int32(254), max(int32(230), a.height-160)) }

func (a *application) paintShare(dc uintptr, x, w int32) {
	content := a.share.content()
	line := func(text string, left, y, width, height int32, font, color uintptr) {
		paintText(dc, text, rect{a.s(left), a.s(y), a.s(left + width), a.s(y + height)}, font, color, 0x24|0x8000)
	}
	line("分享本机应用", x, 66, w, 34, a.titleFont, a.kumo.textStrong)
	line("只分享你选中的应用，家人接受邀请后就能打开。", x, 104, w, 24, a.smallFont, a.kumo.textSubtle)
	top := a.shareActionY() - 16
	card := rect{a.s(x), a.s(140), a.s(x + w), a.s(top)}
	ringedBox(dc, card, a.kumo.hairline, a.kumo.elevated, a.s(12))
	dot := a.kumo.dotNeutral
	switch {
	case a.share.pending != "" || a.share.checking:
		dot = a.kumo.brand
	case a.share.state == localhostrole.Running:
		dot = a.kumo.dotSuccess
	case a.share.state != localhostrole.Missing:
		dot = a.kumo.dotWarning
	}
	rounded(dc, rect{a.s(x + 16), a.s(160), a.s(x + 24), a.s(168)}, dot, a.s(4))
	line(content.status, x+34, 152, w-46, 24, a.strongFont, a.kumo.textStrong)
	if a.share.canCancel() {
		bar := rect{a.s(x + 16), a.s(188), a.s(x + w - 16), a.s(194)}
		rounded(dc, bar, a.kumo.recessed, a.s(3))
		bar.right = bar.left + (bar.right-bar.left)*int32(a.share.percent)/100
		if bar.right > bar.left {
			rounded(dc, bar, a.kumo.brand, min(a.s(3), (bar.right-bar.left)/2))
		}
	} else {
		line(content.detail, x+16, 180, w-32, 24, a.smallFont, a.kumo.textSubtle)
	}
	stepsY := a.shareActionY() + 46
	if stepsY+86 < a.height-40 {
		line("分享步骤", x, stepsY, w, 22, a.strongFont, a.kumo.textStrong)
		line("1  安装并启动家庭主机", x, stepsY+24, w, 22, a.smallFont, a.kumo.textSubtle)
		line("2  在管理页添加网页、远程桌面或文件夹", x, stepsY+46, w, 22, a.smallFont, a.kumo.textSubtle)
		line("3  邀请家人，勾选允许访问的应用", x, stepsY+68, w, 22, a.smallFont, a.kumo.textSubtle)
	}
}

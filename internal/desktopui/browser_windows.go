package desktopui

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
	"unsafe"

	"lazywolf/internal/client"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
)

const (
	idBrowserText = 134 + iota
	idBrowserInsert
	idBrowserDelete
	idBrowserRetry
	idDashboardPreview
)

const (
	browserReplyTimeout = 25 * time.Second
	browserTextLimit    = 4096 // UTF-16 code units. Validate the 256-rune limit before sending.
)

var (
	errBrowserDisplay = errors.New("cannot display browser frame")
	errBrowserInput   = errors.New("cannot send browser input")
)

// Only the message loop mutates this state. A new opening always gets a
// different identity, even when the service and the selected user match.
type browserView struct {
	service desktop.Service
	profile string
	pid     uint32
	ctx     context.Context
	cancel  context.CancelCauseFunc
	size    devicecatalog.WindowSize
	stream  client.WindowStream
	browserSurface
	wait        *time.Timer
	scroll      devicecatalog.WindowInput
	failure     string
	interrupted bool
	preview     bool
}

type browserDial func(context.Context, devicecatalog.WindowSize) (client.WindowStream, error)

func (a *application) openBrowser(s desktop.Service) {
	a.openWindowView(s, false)
}

func (a *application) openWindowView(s desktop.Service, preview bool) {
	if !s.IsWindow() {
		a.setNotice("浏览器不可用，请刷新应用列表")
		a.render()
		return
	}
	if !preview && a.previewing() && a.viewer.service == s {
		a.expandDashboard()
		return
	}
	controller := a.controller
	if a.managed() {
		profile, pid := a.backgroundID(), a.startup.pid
		a.startWindowView(s, preview, func(ctx context.Context, size devicecatalog.WindowSize) (client.WindowStream, error) {
			return clientsvc.OpenWindow(ctx, profile, pid, s, size)
		})
		return
	}
	a.startWindowView(s, preview, func(ctx context.Context, size devicecatalog.WindowSize) (client.WindowStream, error) {
		return controller.OpenWindow(ctx, s, size)
	})
}

func (a *application) startWindowView(s desktop.Service, preview bool, dial browserDial) {
	if preview && (s.Kind != "dashboard" || !s.IsWindow()) {
		return
	}
	if a.viewer != nil {
		a.closeBrowser()
	} else if a.page != "home" {
		a.goHome()
	}
	ctx, cancel := context.WithCancelCause(a.ctx)
	v := &browserView{
		service: s, profile: a.snapshot.Selected, pid: a.startup.pid,
		ctx: ctx, cancel: cancel, preview: preview,
	}
	v.armTimeout()
	a.setNotice("")
	a.page, a.viewer = "browser", v
	// Negotiate once at full size. Expanding a preview must never leave a
	// low-resolution page, consume another viewer slot or reload a dashboard.
	v.size = browserSize(a.browserArea())
	if preview {
		a.page = "home"
	}
	a.render()
	go func() {
		stream, err := dial(ctx, v.size)
		if err == nil {
			stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
			err = a.readBrowser(v, stream)
			if stop() {
				_ = stream.Close()
			}
		}
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
		cancel(nil)
		a.post(func() {
			if a.viewer == v && !v.failed() && !a.closing {
				v.failure = v.browserError(err, stream != nil, v.stream != nil)
				a.failBrowser()
			}
		})
	}()
}

func (v *browserView) armTimeout() {
	v.wait = time.AfterFunc(browserReplyTimeout, func() { v.cancel(context.DeadlineExceeded) })
}

func (v *browserView) label() string {
	if v.service.Kind == "dashboard" {
		return "看板"
	}
	return "浏览器"
}

// The transport may include private page data or network details in an
// error. Show only known causes and the last completed stage.
func (v *browserView) browserError(err error, connected, opened bool) string {
	label := v.label()
	switch {
	case errors.Is(err, devicecatalog.ErrWindowBusy):
		return label + "正在使用中，请稍后重试。"
	case errors.Is(err, devicecatalog.ErrAuth):
		return label + "授权未通过，请联系管理员确认这台电脑的权限。"
	case errors.Is(err, devicecatalog.ErrThrottled):
		return "操作过于频繁，请稍后重试。"
	case errors.Is(err, devicecatalog.ErrUnsupported):
		return "当前连接不支持" + label + "，请检查客户端和家庭主机版本。"
	case errors.Is(err, devicecatalog.ErrUnavailable):
		return "家庭主机的" + label + "暂不可用，请稍后重试。"
	case errors.Is(err, devicecatalog.ErrReply):
		return label + "返回的数据不符合要求，已停止显示。"
	case errors.Is(err, errBrowserDisplay):
		return "这台电脑无法显示" + label + "画面，请关闭其他应用后重试。"
	case errors.Is(err, errBrowserInput):
		return "未能发送操作，请重新打开" + label + "。"
	case errors.Is(err, context.DeadlineExceeded):
		return "等待" + label + "响应超时，请检查连接后重试。"
	case opened:
		return label + "连接已中断，请重试。"
	case connected:
		return "未收到网页画面就已断开，请管理员在该应用中点「管理 → 检查网页」。"
	default:
		return "未能建立" + label + "连接，请检查懒狼的连接状态后重试。"
	}
}

// Decode off the UI thread. At most one decoded frame can be in the message
// queue. Dynamic page changes must not acknowledge an outstanding gesture.
func (a *application) readBrowser(v *browserView, stream client.WindowStream) error {
	for v.ctx.Err() == nil {
		data, err := stream.ReadMessage()
		if err != nil {
			return err
		}
		pixels, update, err := decodeBrowserFrame(data, v.size)
		if err != nil {
			return err
		}
		delivered := make(chan struct{})
		a.post(func() {
			defer close(delivered)
			defer clear(pixels)
			if a.viewer != v || v.ctx.Err() != nil {
				return
			}
			if (update && v.stream == nil) || (!update && v.wait == nil) {
				v.cancel(devicecatalog.ErrReply)
				return
			}
			if !v.update(v.size, pixels) {
				v.cancel(errBrowserDisplay)
				return
			}
			if !update {
				v.wait.Stop()
				v.wait, v.stream = nil, stream
				if next := v.scroll; next.Delta != 0 {
					v.scroll = devicecatalog.WindowInput{}
					a.sendBrowser(next)
				}
				a.browserControls()
			}
			if v.preview {
				r := a.previewArea()
				invalidateRect.Call(a.hwnd, uintptr(unsafe.Pointer(&r)), 0)
			} else {
				invalidateRect.Call(a.hwnd, 0, 0)
			}
		})
		select {
		case <-delivered:
		case <-v.ctx.Done():
			return v.ctx.Err()
		}
	}
	return v.ctx.Err()
}

func (a *application) releaseBrowser() {
	v := a.viewer
	if v.wait != nil {
		v.wait.Stop()
		v.wait = nil
	}
	v.cancel(nil)
	v.stream, v.scroll = nil, devicecatalog.WindowInput{}
	v.release()
	if v.preview {
		return
	}
	setText(a.controls[idBrowserText], "")
	sendMessage.Call(a.controls[idBrowserText], 0xcd, 0, 0) // EM_EMPTYUNDOBUFFER
}

func (a *application) previewing() bool { return a.viewer != nil && a.viewer.preview }

// A preview belongs to exactly one selected row. Do not reopen it when an
// identical grant returns or the user switches back to the list.
func (a *application) dismissPreview() {
	if a.previewing() {
		a.releaseBrowser()
		a.viewer = nil
	}
}

func (a *application) expandDashboard() {
	if !a.previewing() {
		return
	}
	v := a.viewer
	item, ok := a.selectedService()
	if !ok || v.service != item || a.browserUnavailable() != "" || !a.confirmService(item) || a.viewer != v || v.ctx.Err() != nil {
		a.dismissPreview()
		a.setNotice("看板连接已变更，请重新打开")
		a.render()
		return
	}
	a.viewer.preview, a.page = false, "browser"
	a.render()
	a.focus(idBack)
}

func (a *application) closeBrowser() {
	if a.viewer != nil {
		a.releaseBrowser()
		a.viewer, a.page = nil, "home"
	}
}

// Keep the explanation on the page, but immediately clear the remote
// surface and all input, even while a pending dial or read is unwinding.
func (a *application) failBrowser() {
	if a.previewing() {
		_, reason := a.browserFeedback()
		a.dismissPreview()
		a.setNotice(reason)
		a.render()
		return
	}
	a.releaseBrowser()
	a.render()
	if a.canRetryBrowser() {
		a.focus(idBrowserRetry)
	} else {
		a.focus(idBack)
	}
}

func (v *browserView) failed() bool { return v.interrupted || v.failure != "" }

// A restored connection permits a fresh attempt. Keep any earlier browser
// error visible and never resume the old stream.
func (a *application) browserFeedback() (string, string) {
	v := a.viewer
	label := "网页"
	if v.service.Kind == "dashboard" {
		label = "看板"
	}
	if reason := a.browserUnavailable(); reason != "" {
		return "无法显示" + label, reason
	}
	if v.interrupted {
		if v.failure != "" {
			return "连接已恢复", "上次打开时，" + v.failure
		}
		return "连接已恢复", "点「重试」重新打开" + label + "。"
	}
	return "无法显示" + label, v.failure
}

func (a *application) browserUnavailable() string {
	v, s := a.viewer, a.snapshot
	switch {
	case s.State == desktop.StateRevoked && v.profile == s.Selected:
		return "设备授权无效，请返回首页重新核验或联系管理员。"
	case s.State != desktop.StateConnected:
		return "懒狼连接已中断，请在连接恢复后重试。"
	case v.pid != a.startup.pid || v.profile != s.Selected:
		return "当前连接已切换，请返回应用列表重新选择" + v.label() + "。"
	case !slices.Contains(s.Services, v.service):
		return v.label() + "授权或应用信息已变更，请返回应用列表确认。"
	}
	return ""
}

func (a *application) canRetryBrowser() bool {
	return a.viewer != nil && a.viewer.failed() && !a.closing && !a.working &&
		!a.disconnecting && !a.snapshot.Busy && a.browserUnavailable() == ""
}

func (a *application) retryBrowser() {
	if !a.canRetryBrowser() {
		return
	}
	v := a.viewer
	// Refresh the profile, service activation and selected grant. OpenWindow
	// then checks the live grant again and creates a completely new stream.
	a.reloadBackground()
	if a.viewer == v && a.canRetryBrowser() {
		a.openBrowser(v.service)
	}
}

func (a *application) renderBrowser() {
	order := []int{idBack, idBrowserText, idBrowserInsert, idBrowserDelete}
	if a.viewer.failed() {
		order = []int{idBack, idBrowserRetry}
	} else if a.viewer.service.Kind == "dashboard" {
		order = []int{idBack}
	}
	for id, h := range a.controls {
		visible(h, slices.Contains(order, id))
	}
	enabled(a.controls[idBack], true)
	enabled(a.controls[idBrowserRetry], a.canRetryBrowser())
	a.browserControls()
	previous := uintptr(0)
	for _, id := range order {
		setWindowPos.Call(a.controls[id], previous, 0, 0, 0, 0, 0x13)
		previous = a.controls[id]
	}
	a.layout()
}

func (a *application) browserText() devicecatalog.WindowInput {
	return devicecatalog.WindowInput{Kind: "text", Text: textOf(a.controls[idBrowserText], browserTextLimit)}
}

func (a *application) browserControls() {
	v := a.viewer
	ready := v.service.Kind != "dashboard" && v.stream != nil && v.ctx.Err() == nil
	enabled(a.controls[idBrowserText], ready)
	enabled(a.controls[idBrowserInsert], ready && v.wait == nil && a.browserText().Valid(v.size))
	enabled(a.controls[idBrowserDelete], ready && v.wait == nil)
}

func (a *application) browserCommand(id, event int) {
	switch {
	case id == idBrowserRetry && event == 0:
		a.retryBrowser()
	case id == idBrowserText && (event == 0x100 || event == 0x200):
		invalidateRect.Call(a.hwnd, 0, 0)
	case id == idBrowserText && event == 0x300: // EN_CHANGE
		a.browserControls()
		invalidateRect.Call(a.hwnd, 0, 0)
	case id == idBrowserInsert && event == 0:
		if a.sendBrowser(a.browserText()) {
			setText(a.controls[idBrowserText], "")
			a.focus(idBrowserText)
		}
	case id == idBrowserDelete && event == 0:
		a.sendBrowser(devicecatalog.WindowInput{Kind: "backspace"})
	}
}

var screenToClient = user.NewProc("ScreenToClient")

func (a *application) browserPointer(l uintptr, delta int) bool {
	p := point{int32(int16(l)), int32(int16(l >> 16))}
	if a.previewing() {
		b := a.previewArea()
		if delta == 0 && p.x >= b.left && p.x < b.right && p.y >= b.top && p.y < b.bottom {
			a.expandDashboard()
			return true
		}
		return false
	}
	if delta == 0 && a.viewer.service.Kind == "dashboard" {
		return false
	}
	if delta != 0 {
		if ok, _, _ := screenToClient.Call(a.hwnd, uintptr(unsafe.Pointer(&p))); ok == 0 {
			return false
		}
	}
	in, ok := browserGesture(a.browserArea(), a.viewer.size, p, delta)
	if ok && a.sendBrowser(in) && delta == 0 {
		a.focus(idBrowserText)
	}
	return ok
}

func (a *application) sendBrowser(in devicecatalog.WindowInput) bool {
	v := a.viewer
	if v.preview || v.stream == nil || v.ctx.Err() != nil || !in.Valid(v.size) ||
		v.service.Kind == "dashboard" && in.Kind != "scroll" {
		return false
	}
	if v.wait != nil {
		// Keep only a single bounded wheel movement while waiting. Never
		// buffer taps or text for a different page or a later connection.
		if in.Kind == "scroll" {
			in.Delta = max(-1920, min(1920, in.Delta+v.scroll.Delta))
			v.scroll = in
		}
		return false
	}
	data, err := json.Marshal(in)
	if err != nil || len(data) > devicecatalog.WindowInputMax {
		return false
	}
	v.armTimeout()
	a.browserControls()
	invalidateRect.Call(a.hwnd, 0, 0)
	stream := v.stream
	go func() {
		defer clear(data)
		if v.ctx.Err() == nil && stream.WriteMessage(data) != nil {
			v.cancel(errBrowserInput)
		}
	}()
	return true
}

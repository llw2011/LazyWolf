//go:build windows

package main

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"lazywolf/internal/relaypair"
)

const (
	relayTitle   = "懒狼 · 独立中继"
	panelRefresh = 101 + iota
	panelCopy
	panelPrimary
	panelSecondary
	panelComplete = 0x8000 + 17
)

type panelView struct {
	title, guide, note, primary, secondary string
	create, remove                         string
}

// All state comes from the service. In particular, closing this window
// does not stop the relay, revoke a pairing or cancel an issued invitation.
func describeRelay(s panelState, now time.Time) panelView {
	if s.Address == "" {
		return panelView{title: "暂时联系不上中继", guide: "请确认本机的懒狼中继服务正在运行，然后刷新。"}
	}
	v := panelView{title: "等待家庭主机配对", guide: "在家庭主机打开「设置 → 独立中继」，粘贴配对邀请。", primary: "复制配对邀请", create: "INVITE", note: "邀请有效期为 10 分钟，请只发给家庭主机管理员。"}
	if s.Paired {
		v = panelView{title: "家庭主机离线", guide: "家庭主机上线后会自动连接。", primary: "更换家庭主机", create: "ROTATE", secondary: "解除配对", remove: "REVOKE", note: "关闭此窗口不会停止中继。"}
		if s.Online {
			v.title = "家庭主机已连接"
			v.guide = "现在可以在家庭主机的「我的设备」里邀请家人。"
		}
	}
	if s.Expires > now.Unix() {
		if s.Paired {
			v.guide = "新主机接受邀请后，将替换原来的家庭主机。"
		} else {
			v.title = "等待接受邀请"
		}
		v.note = "邀请在 " + time.Unix(s.Expires, 0).Format("15:04:05") + " 失效。完成配对后点「刷新」。"
		v.primary, v.secondary, v.remove = "重新生成并复制", "取消邀请", "CANCEL"
	}
	return v
}

// Never place the secret in a label, command line, log or URL query.
// A single paste supplies the public address and the separate pairing code.
// The home validates the advertised address with the pinned relay.
func panelInvitation(s panelState, now time.Time) string {
	if s.Expires <= now.Unix() || s.Expires > now.Add(inviteTTL).Unix() {
		return ""
	}
	addr, err := relaypair.Address(s.Address)
	if err != nil || addr != s.Address {
		return ""
	}
	i, err := relaypair.Parse(s.Code, "")
	if err != nil || s.Code != i.Link() || addr == i.Target().Address {
		return ""
	}
	return "lazywolf://relay/v1?entry=" + url.QueryEscape(addr) + "#" + i.Code()
}

var (
	panelUser     = windows.NewLazySystemDLL("user32.dll")
	panelGDI      = windows.NewLazySystemDLL("gdi32.dll")
	panelKernel   = windows.NewLazySystemDLL("kernel32.dll")
	panelSetText  = panelUser.NewProc("SetWindowTextW")
	panelDefProc  = panelUser.NewProc("DefWindowProcW")
	panelDraw     = panelUser.NewProc("DrawTextW")
	panelSend     = panelUser.NewProc("SendMessageW")
	panelPost     = panelUser.NewProc("PostMessageW")
	panelEnable   = panelUser.NewProc("EnableWindow")
	panelShow     = panelUser.NewProc("ShowWindow")
	panelCreate   = panelUser.NewProc("CreateWindowExW")
	panelInk      = panelGDI.NewProc("SetTextColor")
	panelSelect   = panelGDI.NewProc("SelectObject")
	panelStock    = panelGDI.NewProc("GetStockObject")
	panelGetText  = panelUser.NewProc("GetWindowTextW")
	panelSequence = panelUser.NewProc("GetClipboardSequenceNumber")
	panelTake     = panelUser.NewProc("OpenClipboard")
	panelRelease  = panelUser.NewProc("CloseClipboard")
	panelEmpty    = panelUser.NewProc("EmptyClipboard")
	panelPut      = panelUser.NewProc("SetClipboardData")
)

func pWide(s string) *uint16  { p, _ := windows.UTF16PtrFromString(s); return p }
func pSigned(v int32) uintptr { return uintptr(int64(v)) }

// For native Windows memory supplied to WM_DRAWITEM and GlobalLock only.
func pNative(v uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&v)) }

func runPanel() int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	fail := func(msg string) int {
		windows.MessageBox(0, pWide(msg), pWide(relayTitle), 0x30)
		return 1
	}
	path, err := verifiedPanelPath()
	if err != nil {
		return fail("请从开始菜单打开已安装的懒狼中继。")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		if len(os.Args) != 1 && (len(os.Args) != 2 || os.Args[1] != "manage") {
			return fail("管理中继需要管理员权限。")
		}
		err := windows.ShellExecute(0, pWide("runas"), pWide(path), pWide("manage -elevated"), pWide(filepath.Dir(path)), windows.SW_NORMAL)
		if err == windows.ERROR_CANCELLED {
			return 1
		}
		if err != nil {
			return fail("无法获得管理员权限，请重新打开懒狼中继。")
		}
		return 0
	}
	// Keep Setup from stopping a relay while its manager holds the image.
	guard, err := windows.CreateMutex(nil, false, pWide(`Global\LazyWolfRelayPanel`))
	if err != nil && err != windows.ERROR_ALREADY_EXISTS {
		return fail("无法确认安装状态，请稍后重试。")
	}
	defer windows.CloseHandle(guard)
	p := &relayPanel{result: make(chan panelResult, 1)}
	if !p.show() {
		return fail("无法打开中继管理窗口。")
	}
	return 0
}

type pBox struct{ l, t, r, b int32 }
type pMessage struct {
	wnd     uintptr
	id      uint32
	w, l    uintptr
	tick    uint32
	x, y    int32
	private uint32
}
type pClass struct {
	size, style                        uint32
	proc                               uintptr
	classExtra, windowExtra            int32
	instance, icon, cursor, background uintptr
	menu, name                         *uint16
	smallIcon                          uintptr
}
type pItem struct {
	typ, id, item, action, state uint32
	hwnd, dc                     uintptr
	box                          pBox
	data                         uintptr
}
type panelResult struct {
	state  panelState
	failed bool
}
type relayPanel struct {
	hwnd, instance                                                 uintptr
	dpi                                                            int32
	title, guide, address, note, primary, secondary, refresh, copy uintptr
	bodyFont, headingFont, buttonFont                              uintptr
	state                                                          panelState
	view                                                           panelView
	busy                                                           string
	result                                                         chan panelResult
	sequence, written                                              uintptr
	warning                                                        bool
}

func (p *relayPanel) px(n int32) int32 { return (n*p.dpi + 48) / 96 }
func (p *relayPanel) font(sz int32, weight uintptr) uintptr {
	f, _, _ := panelGDI.NewProc("CreateFontW").Call(pSigned(-p.px(sz)), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(pWide("Microsoft YaHei UI"))))
	return f
}

func (p *relayPanel) show() bool {
	panelUser.NewProc("SetProcessDPIAware").Call()
	p.dpi = 96
	if dpi := panelUser.NewProc("GetDpiForSystem"); dpi.Find() == nil {
		if d, _, _ := dpi.Call(); d >= 96 && d <= 768 {
			p.dpi = int32(d)
		}
	}
	p.instance, _, _ = panelKernel.NewProc("GetModuleHandleW").Call(0)
	cursor, _, _ := panelUser.NewProc("LoadCursorW").Call(0, 32512)
	icon, _, _ := panelUser.NewProc("LoadIconW").Call(p.instance, 1)
	cls := pClass{size: uint32(unsafe.Sizeof(pClass{})), proc: windows.NewCallback(p.proc), instance: p.instance, cursor: cursor, icon: icon, background: 6, name: pWide("LazyWolfRelayManager")}
	if ok, _, _ := panelUser.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&cls))); ok == 0 {
		return false
	}
	defer panelUser.NewProc("UnregisterClassW").Call(uintptr(unsafe.Pointer(cls.name)), p.instance)
	const style = 0x02ca0000 // caption, close, minimize, clip child controls
	var work pBox
	if ok, _, _ := panelUser.NewProc("SystemParametersInfoW").Call(0x30, 0, uintptr(unsafe.Pointer(&work)), 0); ok == 0 {
		return false
	}
	b := pBox{r: p.px(504), b: p.px(296)}
	if ok, _, _ := panelUser.NewProc("AdjustWindowRectEx").Call(uintptr(unsafe.Pointer(&b)), style, 0, 0); ok == 0 {
		return false
	}
	width, height := b.r-b.l, b.b-b.t
	x, y := work.l+max(0, (work.r-work.l-width)/2), work.t+max(0, (work.b-work.t-height)/2)
	p.hwnd, _, _ = panelCreate.Call(0, uintptr(unsafe.Pointer(cls.name)), uintptr(unsafe.Pointer(pWide(relayTitle))), style, pSigned(x), pSigned(y), uintptr(width), uintptr(height), 0, 0, p.instance, 0)
	if p.hwnd == 0 {
		return false
	}
	p.bodyFont, p.headingFont, p.buttonFont = p.font(14, 400), p.font(23, 650), p.font(14, 550)
	defer func() {
		if p.hwnd != 0 {
			panelUser.NewProc("DestroyWindow").Call(p.hwnd)
		}
		for _, f := range []uintptr{p.bodyFont, p.headingFont, p.buttonFont} {
			panelGDI.NewProc("DeleteObject").Call(f)
		}
	}()
	missing := false
	control := func(id uintptr, label string, left, top, w, h int32, font uintptr) uintptr {
		class, flags := "STATIC", uintptr(0x50004280) // SS_NOPREFIX, SS_CENTERIMAGE, SS_ENDELLIPSIS
		if id != 0 {
			class, flags = "BUTTON", 0x5001000b
		} // WS_TABSTOP and BS_OWNERDRAW
		wnd, _, _ := panelCreate.Call(0, uintptr(unsafe.Pointer(pWide(class))), uintptr(unsafe.Pointer(pWide(label))), flags, uintptr(p.px(left)), uintptr(p.px(top)), uintptr(p.px(w)), uintptr(p.px(h)), p.hwnd, id, p.instance, 0)
		if wnd == 0 || font == 0 {
			missing = true
		}
		panelSend.Call(wnd, 0x30, font, 0)
		return wnd
	}
	p.title = control(0, "正在检查中继…", 28, 22, 336, 38, p.headingFont)
	p.guide = control(0, "", 28, 65, 448, 26, p.bodyFont)
	control(0, "设备访问地址", 28, 111, 448, 22, p.bodyFont)
	p.address = control(0, "", 28, 136, 330, 36, p.buttonFont)
	p.note = control(0, "", 28, 251, 448, 26, p.bodyFont)
	p.primary = control(panelPrimary, "复制配对邀请", 28, 198, 167, 40, p.buttonFont)
	p.secondary = control(panelSecondary, "", 207, 198, 120, 40, p.buttonFont)
	p.refresh = control(panelRefresh, "刷新", 378, 24, 98, 34, p.buttonFont)
	p.copy = control(panelCopy, "复制地址", 378, 136, 98, 36, p.buttonFont)
	if missing {
		return false
	}
	p.start("STATUS")
	panelShow.Call(p.hwnd, 5)
	var msg pMessage
	get := panelUser.NewProc("GetMessageW")
	dialog := panelUser.NewProc("IsDialogMessageW")
	translate, dispatch := panelUser.NewProc("TranslateMessage"), panelUser.NewProc("DispatchMessageW")
	for {
		ret, _, _ := get.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			return ret == 0
		}
		if handled, _, _ := dialog.Call(p.hwnd, uintptr(unsafe.Pointer(&msg))); handled != 0 {
			continue
		}
		translate.Call(uintptr(unsafe.Pointer(&msg)))
		dispatch.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func caption(w uintptr, s string) { panelSetText.Call(w, uintptr(unsafe.Pointer(pWide(s)))) }

func (p *relayPanel) draw(d *pItem) {
	const (
		disabled = 4
		pressed  = 1
		focused  = 16
	)
	var text [48]uint16
	panelGetText.Call(d.hwnd, uintptr(unsafe.Pointer(&text[0])), uintptr(len(text)))
	bg, fg := uintptr(0xf4f3f0), uintptr(0x42403b)
	if d.hwnd == p.primary {
		bg, fg = 0x586912, 0xffffff
		if d.state&pressed != 0 {
			bg = 0x404d0a
		}
	} else {
		if d.hwnd == p.secondary && p.view.remove == "REVOKE" {
			fg = 0x2833a6
		}
		if d.state&pressed != 0 {
			bg = 0xe3e0dc
		}
	}
	if d.state&disabled != 0 {
		bg, fg = 0xf2f1f0, 0x797875
	}
	box := d.box
	panelUser.NewProc("FillRect").Call(d.dc, uintptr(unsafe.Pointer(&box)), 6)
	brush, _, _ := panelGDI.NewProc("CreateSolidBrush").Call(bg)
	pen, _, _ := panelStock.Call(8) // NULL_PEN
	oldBrush, _, _ := panelSelect.Call(d.dc, brush)
	oldPen, _, _ := panelSelect.Call(d.dc, pen)
	r := uintptr(p.px(14))
	panelGDI.NewProc("RoundRect").Call(d.dc, pSigned(box.l), pSigned(box.t), pSigned(box.r), pSigned(box.b), r, r)
	panelSelect.Call(d.dc, oldPen)
	panelSelect.Call(d.dc, oldBrush)
	panelGDI.NewProc("DeleteObject").Call(brush)
	f, _, _ := panelSelect.Call(d.dc, p.buttonFont)
	panelGDI.NewProc("SetBkMode").Call(d.dc, 1)
	panelInk.Call(d.dc, fg)
	panelDraw.Call(d.dc, uintptr(unsafe.Pointer(&text[0])), ^uintptr(0), uintptr(unsafe.Pointer(&box)), 0x825)
	panelSelect.Call(d.dc, f)
	if d.state&focused != 0 {
		i := p.px(4)
		box.l += i
		box.t += i
		box.b -= i
		box.r -= i
		panelUser.NewProc("DrawFocusRect").Call(d.dc, uintptr(unsafe.Pointer(&box)))
	}
}

func (p *relayPanel) proc(hwnd uintptr, msg uint32, w, l uintptr) uintptr {
	switch msg {
	case 0x138: // WM_CTLCOLORSTATIC
		color := uintptr(0x66625e)
		switch l {
		case p.title, p.address:
			color = 0x28241c
		case p.note:
			if p.warning {
				color = 0x2833a6
			} else {
				color = 0x586912
			}
		}
		panelInk.Call(w, color)
		panelGDI.NewProc("SetBkColor").Call(w, 0xffffff)
		white, _, _ := panelStock.Call(0)
		return white
	case 0x2b: // WM_DRAWITEM from native buttons
		if l != 0 && w >= panelRefresh && w <= panelSecondary {
			p.draw((*pItem)(pNative(l)))
			return 1
		}
	case 0x111: // WM_COMMAND
		if w == 2 && l == 0 {
			panelUser.NewProc("DestroyWindow").Call(hwnd)
			return 0
		}
		if p.busy != "" || w>>16 != 0 {
			return 0
		}
		if w == 1 && l == 0 {
			l, _, _ = panelUser.NewProc("GetFocus").Call()
		}
		if l == 0 {
			return 0
		}
		switch l {
		case p.refresh:
			p.start("STATUS")
		case p.copy:
			if p.state.Address != "" && panelWrite(hwnd, p.state.Address, false, 0) {
				p.written = 0
				p.feedback("已复制设备访问地址。", false)
			} else {
				p.feedback("暂时无法复制，请重试。", true)
			}
		case p.primary:
			if p.view.create == "" {
				return 0
			}
			if p.state.Expires > time.Now().Unix() {
				if !p.ask("要重新生成邀请吗？原来的邀请会立即失效。") {
					return 0
				}
			} else if p.view.create == "ROTATE" && !p.ask("要为新主机复制邀请吗？新主机接受后，原主机将断开。") {
				return 0
			}
			p.start(p.view.create)
		case p.secondary:
			if p.view.remove == "REVOKE" && !p.ask("确定解除配对吗？这台中继上的现有连接将立即断开。") {
				return 0
			}
			if p.view.remove != "" {
				p.start(p.view.remove)
			}
		}
		return 0
	case panelComplete:
		select {
		case result := <-p.result:
			p.finish(result)
		default:
		}
		return 0
	case 0x113: // expiry only, no periodic status requests
		if w == 1 {
			panelUser.NewProc("KillTimer").Call(hwnd, w)
			if p.busy == "" && p.state.Expires != 0 && p.state.Expires <= time.Now().Unix() {
				p.clearExpired()
				p.start("STATUS")
			}
		}
		return 0
	case 2:
		p.hwnd = 0
		panelUser.NewProc("PostQuitMessage").Call(0)
		return 0
	}
	ret, _, _ := panelDefProc.Call(hwnd, uintptr(msg), w, l)
	return ret
}

func (p *relayPanel) ask(question string) bool {
	ret, _ := windows.MessageBox(windows.HWND(p.hwnd), pWide(question), pWide(relayTitle), 0x134) // yes/no, default no
	return ret == 6
}
func (p *relayPanel) feedback(text string, warning bool) {
	p.warning = warning
	caption(p.note, text)
}
func (p *relayPanel) start(action string) {
	if p.busy != "" || p.hwnd == 0 {
		return
	}
	p.busy = action
	p.sequence, _, _ = panelSequence.Call()
	for _, h := range []uintptr{p.refresh, p.copy, p.primary, p.secondary} {
		panelEnable.Call(h, 0)
	}
	if action == "STATUS" {
		p.feedback("正在刷新…", false)
	} else {
		p.feedback("正在处理…", false)
	}
	if p.state.Address == "" {
		panelShow.Call(p.primary, 0)
		panelShow.Call(p.secondary, 0)
	}
	go func(wnd uintptr) {
		state, err := relayAction(action)
		p.result <- panelResult{state, err != nil}
		panelPost.Call(wnd, panelComplete, 0, 0)
	}(p.hwnd)
}

func (p *relayPanel) finish(reply panelResult) {
	action := p.busy
	p.busy = ""
	now := time.Now()
	s := reply.state
	if reply.failed {
		s = panelState{}
	}
	v := describeRelay(s, now)
	note, warn := v.note, false
	if !reply.failed && s.Expires <= now.Unix() {
		p.clearExpired()
	}
	switch {
	case reply.failed:
		note, warn = "操作未确认，请点「刷新」查看当前状态。", true
	case action == "INVITE" || action == "ROTATE":
		link := panelInvitation(s, now)
		foreground, _, _ := panelUser.NewProc("GetForegroundWindow").Call()
		if link != "" && foreground == p.hwnd && panelWrite(p.hwnd, link, true, p.sequence) {
			p.written, _, _ = panelSequence.Call()
			note = "已复制。" + v.note
		} else {
			note, warn = "未复制邀请，请点「重新生成并复制」重试。", true
		}
	case action == "REVOKE":
		note = "已解除配对。"
	case action == "CANCEL":
		note = "已取消邀请。"
	case action == "STATUS" && p.state.Address != "" && s.Expires <= now.Unix():
		note = "已刷新。" + v.note
	}
	s.Code = ""
	p.state, p.view = s, v
	caption(p.title, v.title)
	caption(p.guide, v.guide)
	caption(p.address, s.Address)
	caption(p.primary, v.primary)
	caption(p.secondary, v.secondary)
	p.feedback(note, warn)
	panelEnable.Call(p.refresh, 1)
	if s.Address != "" {
		panelEnable.Call(p.copy, 1)
	}
	for i, wnd := range []uintptr{p.primary, p.secondary} {
		if (i == 0 && v.primary != "") || (i == 1 && v.secondary != "") {
			panelEnable.Call(wnd, 1)
			panelShow.Call(wnd, 5)
		} else {
			panelShow.Call(wnd, 0)
		}
	}
	panelUser.NewProc("KillTimer").Call(p.hwnd, 1)
	if wait := time.Until(time.Unix(s.Expires, 0)); wait > 0 && wait <= inviteTTL {
		panelUser.NewProc("SetTimer").Call(p.hwnd, 1, uintptr(wait.Milliseconds()+20), 0)
	}
}

// Never read another application's clipboard. A change of owner or sequence
// number means a later copy must be preserved, even on revoke or expiry.
func (p *relayPanel) clearExpired() {
	if p.written == 0 {
		return
	}
	if opened, _, _ := panelTake.Call(p.hwnd); opened == 0 {
		return
	}
	defer panelRelease.Call()
	owner, _, _ := panelUser.NewProc("GetClipboardOwner").Call()
	seq, _, _ := panelSequence.Call()
	if owner == p.hwnd && seq == p.written {
		panelEmpty.Call()
	}
	p.written = 0
}

// Only an explicit copy command can write. Exclude invitations from Windows
// clipboard history and cloud sync; the current local paste survives closing
// the management window, but redemption expires on the service.
func panelWrite(wnd uintptr, value string, private bool, expected uintptr) bool {
	buf, err := windows.UTF16FromString(value)
	if err != nil || value == "" {
		return false
	}
	defer clear(buf)
	if ok, _, _ := panelTake.Call(wnd); ok == 0 {
		return false
	}
	defer panelRelease.Call()
	if seq, _, _ := panelSequence.Call(); private && seq != expected {
		return false
	}
	if ok, _, _ := panelEmpty.Call(); ok == 0 {
		return false
	}
	if private {
		for _, name := range []string{"CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"} {
			format, _, _ := panelUser.NewProc("RegisterClipboardFormatW").Call(uintptr(unsafe.Pointer(pWide(name))))
			if format == 0 || !panelData(format, []uint16{0, 0}) {
				return false
			}
		}
	}
	return panelData(13, buf)
}

func panelData(format uintptr, buf []uint16) bool {
	h, _, _ := panelKernel.NewProc("GlobalAlloc").Call(0x42, uintptr(2*len(buf)))
	if h == 0 {
		return false
	}
	lock, _, _ := panelKernel.NewProc("GlobalLock").Call(h)
	if lock != 0 {
		copy(unsafe.Slice((*uint16)(pNative(lock)), len(buf)), buf)
		panelKernel.NewProc("GlobalUnlock").Call(h)
		if ok, _, _ := panelPut.Call(format, h); ok != 0 {
			return true
		}
	}
	panelKernel.NewProc("GlobalFree").Call(h)
	return false
}

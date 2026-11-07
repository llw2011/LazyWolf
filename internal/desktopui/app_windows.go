//go:build windows

// Package desktopui implements the Windows desktop without a web runtime.
package desktopui

import (
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/client"
	"lazywolf/internal/desktop"
)

const (
	wmUpdate       = 0x8001
	idProfiles     = 100
	idAdd          = 101
	idImport       = 102
	idConnect      = 103
	idAdvanced     = 104
	idRemove       = 105
	idServices     = 106
	idOpen         = 107
	idCopy         = 108
	idRefresh      = 109
	idBack         = 110
	idCode         = 111
	idSubmit       = 112
	idForwards     = 114
	idSave         = 115
	idUsername     = 116
	idLaunch       = 117
	idKind         = 118
	idAuth         = 119
	idIdentity     = 120
	idPickIdentity = 121
)

type application struct {
	hwnd                                                    uintptr
	posted                                                  atomic.Uintptr
	controller                                              *desktop.Controller
	ctx                                                     context.Context
	cancel                                                  context.CancelFunc
	queueMu                                                 sync.Mutex
	queue                                                   []func()
	controls                                                map[int]uintptr
	snapshot                                                desktop.Snapshot
	page                                                    string
	notice                                                  string
	workingText                                             string
	toastTimer, toastSerial                                 uintptr
	tips                                                    *tooltipManager
	working, closing, disconnecting, hidden                 bool
	dpi                                                     int32
	font, smallFont, titleFont, brandFont, strongFont       uintptr
	white, soft, green, mutedBrush, border, tint, darkGreen uintptr
	fontFace                                                string
	width, height                                           int32
	launchService                                           desktop.Service
	identityFile                                            string
	phone                                                   phonePrivacyState
}

// All native controls and UI state belong to the locked message-loop thread.
// Background work only posts closures; no Go pointer crosses PostMessage.
var current *application
var windowProc = syscall.NewCallback(dispatchWindow)

// Run opens one desktop window. It never auto-connects a saved profile.
func Run(dataDir string) error { return run(dataDir, false, nil) }

// ReportStartupError is shown only after the user launches the application.
// Do not include raw paths, keys or pasted input in the native error dialog.
func ReportStartupError() {
	messageBox.Call(0, uintptr(unsafe.Pointer(utf("无法打开懒狼。请确认当前 Windows 账户可以访问连接数据目录，然后重试。"))), uintptr(unsafe.Pointer(utf("懒狼"))), 0x10)
}

func run(dataDir string, hidden bool, inspect func(*application) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if current != nil {
		return errors.New("客户端窗口已打开")
	}
	if setDPIAware.Find() == nil {
		setDPIAware.Call(^uintptr(3))
	} // PER_MONITOR_AWARE_V2
	a := &application{controls: make(map[int]uintptr), page: "home", dpi: 96, hidden: hidden}
	a.phone.dataDir = filepath.Join(dataDir, "phone-privacy")
	a.ctx, a.cancel = context.WithCancel(context.Background())
	defer a.cancel()
	var err error
	a.controller, err = desktop.New(dataDir, func(s desktop.Snapshot) {
		a.post(func() { a.apply(s) })
	})
	if err != nil {
		return err
	}
	defer a.controller.Close()
	current = a
	defer func() { current = nil; a.releaseGraphics() }()
	instance, _, _ := moduleHandle.Call(0)
	cursor, _, _ := loadCursor.Call(0, 32512)
	icon, _, _ := loadIcon.Call(0, 32512)
	wc := windowClass{proc: windowProc, instance: instance, cursor: cursor, icon: icon, name: utf("LazyWolfDesktopWindow")}
	wc.size = uint32(unsafe.Sizeof(wc))
	atom, _, e := registerClass.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 && e != syscall.Errno(1410) {
		return errors.New("无法创建窗口")
	}
	a.hwnd, _, _ = createWindow.Call(0x10000, uintptr(unsafe.Pointer(wc.name)), uintptr(unsafe.Pointer(utf("懒狼 · LazyWolf"))), 0x00cf0000|0x02000000, 0x80000000, 0x80000000, 960, 700, 0, 0, instance, 0)
	if a.hwnd == 0 {
		return errors.New("无法创建窗口")
	}
	a.posted.Store(a.hwnd)
	if getDPI.Find() == nil {
		d, _, _ := getDPI.Call(a.hwnd)
		if d > 0 {
			a.dpi = int32(d)
		}
	}
	preferred := point{a.s(960), a.s(700)}
	if work, ok := windowWorkArea(a.hwnd); ok {
		bounds, _ := centeredWindowBounds(work, preferred)
		setWindowPos.Call(a.hwnd, 0, signed(bounds.left), signed(bounds.top), signed(bounds.right-bounds.left), signed(bounds.bottom-bounds.top), 0x14)
	} else {
		setWindowPos.Call(a.hwnd, 0, 0, 0, signed(preferred.x), signed(preferred.y), 0x16)
	}
	a.graphics()
	if err := a.createControls(instance); err != nil {
		destroyWindow.Call(a.hwnd)
		return err
	}
	if tips, err := newTooltipManager(a.hwnd, a.dpi); err == nil {
		a.tips = tips
		for _, tip := range []struct {
			id   int
			text string
		}{
			{idRefresh, "重新获取授权服务，会短暂断开当前服务连接。"},
			{idRemove, "仅删除这台电脑保存的连接，不撤销服务器上的设备。"},
			{idPickIdentity, "只引用此文件供本次 SSH 使用，懒狼不会读取或保存私钥内容。"},
			{idPhonePrivacy, "通过 USB 查看应用线索，按需停用或恢复。联网限制在手机端设置。"},
			{idPhoneRefreshDevices, "重新查找已授权 USB 调试的手机，不会自动选择或扫描。"},
			{idPhoneScan, "只读取所选手机当前用户的应用；扫描不会停用或卸载应用。"},
			{idPhoneAudit, "读取权限、签名、APK 中的域名与端口。静态线索不代表实际传输。"},
			{idPhoneDisable, "停用所选应用，确认前会重新核对身份；可恢复原启用状态。"},
			{idPhoneRestore, "按本机操作记录恢复应用状态；已清除的数据不能恢复。"},
			{idPhoneUninstall, "仅从当前手机用户卸载。需有可核对的出厂 APK；应用数据可能丢失。"},
			{idPhonePickADB, "仅在未找到 ADB 时选择本机已有的 adb.exe，不会下载工具。"},
		} {
			_ = tips.Add(a.controls[tip.id], tip.text)
		}
	}
	a.apply(a.controller.Snapshot())
	a.layout()
	if inspect != nil {
		err = inspect(a)
		a.posted.Store(0)
		destroyWindow.Call(a.hwnd)
		// Drain WM_QUIT so another isolated test may create a window on this thread.
		var m message
		for {
			r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			translateMessage.Call(uintptr(unsafe.Pointer(&m)))
			dispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
		return err
	}
	if !hidden {
		showWindow.Call(a.hwnd, 5)
		updateWindow.Call(a.hwnd)
	}
	var m message
	for {
		r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		used, _, _ := isDialogMessage.Call(a.hwnd, uintptr(unsafe.Pointer(&m)))
		if used == 0 {
			translateMessage.Call(uintptr(unsafe.Pointer(&m)))
			dispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
	}
	a.posted.Store(0)
	return nil
}

func (a *application) focus(controlID int) {
	// Hidden native acceptance windows must never activate a parent window or
	// redirect keyboard input when navigation callbacks finish.
	if a.hidden {
		return
	}
	if control := a.controls[controlID]; control != 0 {
		setFocus.Call(control)
	}
}

func (a *application) post(fn func()) {
	a.queueMu.Lock()
	// Notifications are bounded by the controller's event coalescing. UI work
	// is serialized, and no queued work is executed after WM_DESTROY.
	a.queue = append(a.queue, fn)
	a.queueMu.Unlock()
	if h := a.posted.Load(); h != 0 {
		postMessage.Call(h, wmUpdate, 0, 0)
	}
}

func dispatchWindow(h uintptr, msg uint32, w, l uintptr) uintptr {
	a := current
	if a == nil {
		r, _, _ := defWindowProc.Call(h, uintptr(msg), w, l)
		return r
	}
	switch msg {
	case wmUpdate:
		a.queueMu.Lock()
		q := a.queue
		a.queue = nil
		a.queueMu.Unlock()
		for _, fn := range q {
			fn()
		}
		return 0
	case 0x5: // WM_SIZE
		if a.hwnd != 0 {
			a.layout()
		}
		return 0
	case 0x24: // WM_GETMINMAXINFO
		mm := (*minMaxInfo)(nativeMemory(l))
		mm.minTrack = point{a.s(780), a.s(620)}
		if work, ok := windowWorkArea(h); ok {
			mm.minTrack, _ = windowSizeWithin(work, mm.minTrack)
		}
		return 0
	case 0x2e0: // WM_DPICHANGED
		a.dpi = int32(w & 0xffff)
		a.graphics()
		if a.tips != nil {
			a.tips.SetDPI(a.dpi)
		}
		box := (*rect)(nativeMemory(l))
		setWindowPos.Call(h, 0, signed(box.left), signed(box.top), signed(box.right-box.left), signed(box.bottom-box.top), 0x14)
		a.layout()
		return 0
	case 0x111: // WM_COMMAND
		a.command(int(w&0xffff), int(w>>16))
		return 0
	case 0x201: // WM_LBUTTONDOWN on the search frame outside its native edit.
		if a.focusPhoneSearchAt(point{int32(int16(l & 0xffff)), int32(int16((l >> 16) & 0xffff))}) {
			return 0
		}
	case 0x113: // WM_TIMER: a single expiration, never a polling loop.
		if w == a.toastTimer && w != 0 {
			a.setNotice("")
			a.render()
		}
		return 0
	case 0x2b: // WM_DRAWITEM
		a.draw((*drawItem)(nativeMemory(l)))
		return 1
	case 0xf: // WM_PAINT
		a.paint()
		return 0
	case 0x318: // WM_PRINTCLIENT, also used by isolated rendering acceptance
		a.paintContents(w)
		return 0
	case 0x14: // background painted by WM_PAINT
		return 1
	case 0x133, 0x134, 0x138: // edit/listbox/static colors
		setTextColor.Call(w, color(28, 43, 35))
		if l == a.controls[idPhoneSearch] {
			if searchEnabled, _, _ := isWindowEnabled.Call(l); searchEnabled == 0 {
				setTextColor.Call(w, color(103, 119, 109))
				setBKColor.Call(w, color(244, 247, 245))
				return a.soft
			}
		}
		if l == a.controls[idProfiles] {
			setBKColor.Call(w, color(244, 247, 245))
			return a.soft
		}
		setBKColor.Call(w, color(255, 255, 255))
		return a.white
	case 0x10: // WM_CLOSE
		if !a.closing {
			a.closing = true
			a.cancel()
			a.setNotice("正在断开连接…")
			a.render()
			go func() { a.controller.Close(); a.post(func() { a.posted.Store(0); destroyWindow.Call(h) }) }()
		}
		return 0
	case 0x2: // WM_DESTROY
		a.cancelToast()
		if a.tips != nil {
			a.tips.Close()
			a.tips = nil
		}
		a.posted.Store(0)
		postQuit.Call(0)
		return 0
	}
	r, _, _ := defWindowProc.Call(h, uintptr(msg), w, l)
	return r
}

func (a *application) s(n int32) int32 { return (n*a.dpi + 48) / 96 }
func (a *application) cancelToast() {
	if a.toastTimer != 0 {
		killTimer.Call(a.hwnd, a.toastTimer)
		a.toastTimer = 0
	}
}
func (a *application) setNotice(message string) {
	a.cancelToast()
	a.notice = message
}
func (a *application) toast(message string) {
	a.setNotice(message)
	a.toastSerial++
	a.toastTimer = 0x10000 + a.toastSerial
	if timer, _, _ := setTimer.Call(a.hwnd, a.toastTimer, 4000, 0); timer == 0 {
		a.toastTimer = 0
	}
}
func (a *application) releaseGraphics() {
	for _, h := range []uintptr{a.font, a.smallFont, a.titleFont, a.brandFont, a.strongFont, a.white, a.soft, a.green, a.mutedBrush, a.border, a.tint, a.darkGreen} {
		if h != 0 {
			deleteObject.Call(h)
		}
	}
}
func (a *application) graphics() {
	a.releaseGraphics()
	a.white, _, _ = createBrush.Call(color(255, 255, 255))
	a.soft, _, _ = createBrush.Call(color(244, 247, 245))
	a.green, _, _ = createBrush.Call(color(27, 112, 78))
	a.mutedBrush, _, _ = createBrush.Call(color(228, 235, 231))
	a.border, _, _ = createBrush.Call(color(219, 228, 223))
	a.tint, _, _ = createBrush.Call(color(232, 244, 236))
	a.darkGreen, _, _ = createBrush.Call(color(19, 83, 58))
	if a.fontFace == "" {
		a.fontFace = uiFontFace()
	}
	font := func(size, weight int32) uintptr {
		h, _, _ := createFont.Call(signed(-a.s(size)), 0, 0, 0, signed(weight), 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(utf(a.fontFace))))
		return h
	}
	a.font = font(15, 400)
	a.smallFont = font(13, 400)
	a.titleFont = font(28, 600)
	a.brandFont = font(21, 600)
	a.strongFont = font(15, 600)
	for id, h := range a.controls {
		sendMessage.Call(h, 0x30, a.font, 1)
		if id == idProfiles {
			sendMessage.Call(h, 0x1a0, 0, signed(a.s(68)))
		}
		if id == idServices {
			sendMessage.Call(h, 0x1a0, 0, signed(a.s(82)))
		}
		if id == idKind || id == idAuth || id == idPhoneDevices {
			resizeCombo(h, a.dpi)
		}
		if id == idPhonePackages {
			sendMessage.Call(h, 0x1a0, 0, signed(a.s(62)))
		}
	}
}

func (a *application) createControls(instance uintptr) error {
	makeControl := func(id int, class, caption string, style, ex uintptr) error {
		h, _, _ := createWindow.Call(ex, uintptr(unsafe.Pointer(utf(class))), uintptr(unsafe.Pointer(utf(caption))), 0x40000000|0x10000000|0x10000|style, 0, 0, 10, 10, a.hwnd, uintptr(id), instance, 0)
		if h == 0 {
			return errors.New("无法创建界面控件")
		}
		a.controls[id] = h
		sendMessage.Call(h, 0x30, a.font, 1)
		return nil
	}
	for _, b := range []struct {
		id   int
		text string
	}{{idAdd, "＋ 添加连接"}, {idImport, "导入配置"}, {idConnect, "连接"}, {idAdvanced, "高级设置"}, {idRemove, "删除连接"}, {idOpen, "打开服务"}, {idCopy, "复制地址"}, {idRefresh, "刷新服务"}, {idBack, "‹ 返回"}, {idSubmit, "添加并连接"}, {idSave, "保存设置"}, {idLaunch, "打开"}, {idPickIdentity, "选择文件…"}} {
		if err := makeControl(b.id, "BUTTON", b.text, 0xb, 0); err != nil {
			return err
		}
	}
	for _, id := range []int{idProfiles, idServices} {
		if err := makeControl(id, "LISTBOX", "", 0x200000|0x10|0x40|0x100|1, 0); err != nil {
			return err
		}
		height := int32(68)
		if id == idServices {
			height = 82
		}
		sendMessage.Call(a.controls[id], 0x1a0, 0, signed(a.s(height)))
	}
	for _, id := range []int{idCode, idForwards, idUsername} {
		style := uintptr(0x80)
		limit := uintptr(64)
		if id != idUsername {
			style = 0x4 | 0x40 | 0x1000 | 0x200000
			limit = 16384
		}
		if err := makeControl(id, "EDIT", "", style, 0x200); err != nil {
			return err
		}
		sendMessage.Call(a.controls[id], 0xc5, limit, 0)
	}
	if err := makeControl(idIdentity, "EDIT", "", 0x80|0x800, 0x200); err != nil {
		return err
	}
	sendMessage.Call(a.controls[idIdentity], 0xc5, 32767, 0)
	sendMessage.Call(a.controls[idUsername], 0x1501, 1, uintptr(unsafe.Pointer(utf("远程电脑的用户名"))))
	sendMessage.Call(a.controls[idIdentity], 0x1501, 1, uintptr(unsafe.Pointer(utf("尚未选择私钥文件"))))
	if err := makeControl(idKind, "COMBOBOX", "", 0x3|0x10|0x200|0x200000, 0); err != nil {
		return err
	}
	styleCombo(a.controls[idKind], a.dpi)
	for _, name := range []string{"网页 · HTTP", "网页 · HTTPS", "远程桌面 · RDP", "终端 · SSH"} {
		sendMessage.Call(a.controls[idKind], 0x143, 0, uintptr(unsafe.Pointer(utf(name))))
	}
	sendMessage.Call(a.controls[idKind], 0x14e, 0, 0)
	if err := makeControl(idAuth, "COMBOBOX", "", 0x3|0x10|0x200|0x200000, 0); err != nil {
		return err
	}
	styleCombo(a.controls[idAuth], a.dpi)
	for _, name := range []string{"系统默认密钥", "指定私钥文件"} {
		sendMessage.Call(a.controls[idAuth], 0x143, 0, uintptr(unsafe.Pointer(utf(name))))
	}
	sendMessage.Call(a.controls[idAuth], 0x14e, 0, 0)
	return a.createPhoneControls(instance)
}

func (a *application) position(id int, x, y, w, h int32) {
	moveWindow.Call(a.controls[id], signed(a.s(x)), signed(a.s(y)), signed(a.s(w)), signed(a.s(h)), 1)
}
func (a *application) layout() {
	if a.hwnd == 0 {
		return
	}
	var r rect
	getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&r)))
	a.width = r.right * 96 / a.dpi
	a.height = r.bottom * 96 / a.dpi
	w, h := a.width, a.height
	home := a.homeLayout()
	a.position(idProfiles, 16, 132, 192, max(0, home.phone-144))
	sendMessage.Call(a.controls[idProfiles], 0x1a0, 0, signed(a.s(home.profileRow)))
	a.position(idPhonePrivacy, 20, home.phone, 184, 42)
	a.position(idAdd, 20, home.add, 184, 42)
	a.position(idImport, 20, home.importAt, 184, 42)
	x, rw := int32(260), w-296
	connectWidth := min(int32(148), (rw-12)*3/5)
	a.position(idConnect, x, home.connect, connectWidth, home.connectHeight)
	a.position(idAdvanced, x+connectWidth+12, home.connect, min(104, rw-connectWidth-12), home.connectHeight)
	a.position(idRemove, w-140, home.title+1, 104, 34)
	a.position(idServices, x, home.list, rw, home.listHeight)
	sendMessage.Call(a.controls[idServices], 0x1a0, 0, signed(a.s(home.serviceRow)))
	openWidth := min(int32(150), (rw-14)*3/5)
	a.position(idOpen, x, home.actions, openWidth, 42)
	a.position(idCopy, x+openWidth+14, home.actions, min(120, rw-openWidth-14), 42)
	a.position(idRefresh, w-148, home.heading-3, 112, 32)
	a.position(idBack, x, 28, 80, 32)
	a.position(idCode, x, 178, rw, 128)
	a.position(idSubmit, x, 364, 170, 44)
	a.position(idForwards, x, 202, rw, max(96, h-338))
	a.position(idSave, x, h-108, 140, 42)
	f := a.launchLayout()
	a.position(idKind, x, f.kind, rw, 210)
	a.position(idUsername, x, f.user, rw, 34)
	a.position(idAuth, x, f.auth, rw, 160)
	a.position(idIdentity, x, f.identity, max(80, rw-124), 34)
	a.position(idPickIdentity, w-148, f.identity, 112, 34)
	a.position(idLaunch, x, f.action, 168, 40)
	if a.page == "launch" {
		a.position(idBack, x, f.back, 80, 30)
	}
	if a.page == "add" && h < 590 {
		a.position(idBack, x, 16, 80, 30)
		a.position(idCode, x, 155, rw, 106)
		a.position(idSubmit, x, 314, 170, 42)
	}
	if a.page == "home" && len(a.snapshot.Profiles) == 0 {
		addWidth := min(int32(164), (rw-60)*3/5)
		a.position(idAdd, x+24, home.emptyActions, addWidth, 44)
		a.position(idImport, x+36+addWidth, home.emptyActions, min(120, rw-60-addWidth), 44)
	}
	a.layoutPhone()
	invalidateRect.Call(a.hwnd, 0, 1)
}

type homeGeometry struct {
	cardTop, cardHeight, title, badge, connect, connectHeight, heading, list, listHeight, actions int32
	phone, add, importAt, profileRow, serviceRow                                                  int32
	emptyTop, emptyHeight, emptyTitle, emptyText, emptyActions                                    int32
}

func (a *application) homeLayout() homeGeometry {
	// A high-DPI work area can clamp the window below its requested minimum.
	// Spend less space on margins before allowing lists to overlap actions.
	density := min(int32(230), max(int32(0), a.height-360))
	y := func(compact, normal int32) int32 { return compact + (normal-compact)*density/230 }
	f := homeGeometry{
		cardTop: y(8, 28), cardHeight: y(132, 182), title: y(12, 48), badge: y(58, 103),
		connect: y(94, 146), connectHeight: y(36, 44), heading: y(152, 232), list: y(186, 272),
		actions: a.height - y(88, 94), phone: a.height - y(150, 174),
		add: a.height - y(104, 122), importAt: a.height - y(58, 70), profileRow: y(44, 68),
		emptyTop: y(48, 88), emptyHeight: y(230, 264), emptyTitle: y(76, 136),
		emptyText: y(136, 203), emptyActions: y(204, 269),
	}
	f.listHeight = max(0, f.actions-f.list-y(12, 24))
	f.serviceRow = min(int32(82), max(int32(52), f.listHeight))
	return f
}

type launchGeometry struct{ back, title, service, kind, userLabel, user, authLabel, auth, identity, hint, action int32 }

func (a *application) launchLayout() launchGeometry {
	// Collapse whitespace, not controls, when the monitor work area is small
	// after DPI conversion. A known SSH service needs no protocol picker.
	density := min(int32(160), max(int32(0), a.height-430))
	y := func(compact, normal int32) int32 { return compact + (normal-compact)*density/160 }
	f := launchGeometry{back: y(10, 28), title: y(44, 83), service: y(86, 140), kind: y(114, 179), userLabel: y(144, 232), user: y(168, 263), authLabel: y(208, 317), auth: y(234, 348), identity: y(270, 405)}
	if a.launchService.Kind == "ssh" {
		gap := y(26, 52)
		f.userLabel -= gap
		f.user -= gap
		f.authLabel -= gap
		f.auth -= gap
		f.identity -= gap
	}
	f.hint = f.auth + 39
	if a.customIdentity() {
		f.hint = f.identity + 42
	}
	f.action = f.hint + 30
	if a.launchKind() != "ssh" {
		f.action = f.kind + 67
	}
	return f
}

func (a *application) apply(s desktop.Snapshot) {
	if s.Revision < a.snapshot.Revision {
		return
	}
	selected := a.selectedServiceID()
	a.snapshot = s
	list := a.controls[idProfiles]
	sendMessage.Call(list, 0x184, 0, 0)
	for i, p := range s.Profiles {
		sendMessage.Call(list, 0x180, 0, uintptr(unsafe.Pointer(utf(p.Name))))
		if p.Name == s.Selected {
			sendMessage.Call(list, 0x186, uintptr(i), 0)
		}
	}
	list = a.controls[idServices]
	sendMessage.Call(list, 0x184, 0, 0)
	for i, service := range s.Services {
		sendMessage.Call(list, 0x180, 0, uintptr(unsafe.Pointer(utf(service.Name))))
		if service.ID == selected {
			sendMessage.Call(list, 0x186, uintptr(i), 0)
		}
	}
	index, _, _ := sendMessage.Call(list, 0x188, 0, 0)
	if int32(index) < 0 && len(s.Services) > 0 {
		sendMessage.Call(list, 0x186, 0, 0)
	}
	a.render()
}
func (a *application) render() {
	home := a.page == "home"
	busy := a.working || a.snapshot.Busy || a.closing || a.disconnecting
	active := a.snapshot.Active != ""
	for id, h := range a.controls {
		if id >= idPhoneDevices && id <= idPhoneAudit {
			// Phone controls have their own visibility pass. Hiding a focused
			// edit on every EN_CHANGE would disrupt live typing and selection.
			continue
		}
		show := false
		switch id {
		case idAdd, idImport, idPhonePrivacy:
			show = true
		case idProfiles:
			show = len(a.snapshot.Profiles) > 0
		case idConnect, idAdvanced, idRemove:
			show = home && a.snapshot.Selected != ""
		case idServices:
			show = home && len(a.snapshot.Services) > 0
		case idOpen, idCopy:
			show = home && len(a.snapshot.Services) > 0
		case idRefresh:
			show = home && active
		case idBack:
			show = !home
		case idCode, idSubmit:
			show = a.page == "add"
		case idForwards, idSave:
			show = a.page == "advanced"
		case idUsername, idLaunch:
			show = a.page == "launch"
		case idKind:
			show = a.page == "launch" && a.launchService.Kind != "ssh"
		case idAuth:
			show = a.page == "launch" && a.launchKind() == "ssh"
		case idIdentity, idPickIdentity:
			show = a.page == "launch" && a.launchKind() == "ssh" && a.customIdentity()
		}
		visible(h, show)
		enabled(h, !busy)
	}
	for _, id := range []int{idProfiles, idAdd, idImport, idAdvanced, idRemove} {
		enabled(a.controls[id], !busy && !active && home)
	}
	// A pending catalog request can always be cancelled by the main button.
	enabled(a.controls[idConnect], !a.closing && !a.disconnecting && a.snapshot.State != desktop.StateStopping && (!busy || active))
	label := "连接"
	if active {
		label = "断开连接"
		if a.snapshot.State == desktop.StateConnecting || a.snapshot.State == desktop.StateReconnecting {
			label = "取消连接"
		}
	}
	if a.disconnecting || a.snapshot.State == desktop.StateStopping {
		label = "正在断开…"
	} else if a.working && a.workingText == "正在连接…" && !active {
		label = "正在连接…"
	}
	setText(a.controls[idConnect], label)
	available := a.snapshot.State == desktop.StateConnected && !busy
	enabled(a.controls[idOpen], available)
	enabled(a.controls[idCopy], available)
	enabled(a.controls[idRefresh], !busy && active)
	code := strings.TrimSpace(textOf(a.controls[idCode], 16384))
	_, codeErr := claimuri.Parse(code)
	enabled(a.controls[idSubmit], !busy && codeErr == nil)
	setText(a.controls[idSubmit], "添加并连接")
	if a.working && a.page == "add" {
		setText(a.controls[idSubmit], "正在添加…")
	}
	for _, action := range []struct {
		id         int
		text, busy string
	}{
		{idImport, "导入配置", "正在导入…"}, {idSave, "保存设置", "正在保存…"},
		{idRefresh, "刷新服务", "正在刷新…"}, {idRemove, "删除连接", "正在删除…"},
	} {
		text := action.text
		if a.working && a.workingText == action.busy {
			text = action.busy
		}
		setText(a.controls[action.id], text)
	}
	if service, ok := a.selectedService(); ok && service.Kind == "udp" {
		visible(a.controls[idOpen], false)
	}
	if a.page == "launch" {
		kind := a.launchKind()
		visible(a.controls[idUsername], kind == "ssh")
		ready := kind != ""
		if kind == "ssh" {
			ready = sshUser.MatchString(strings.TrimSpace(textOf(a.controls[idUsername], 64))) && (!a.customIdentity() || a.identityFile != "")
			setText(a.controls[idLaunch], "打开 SSH 终端")
		} else {
			setText(a.controls[idLaunch], "打开服务")
		}
		enabled(a.controls[idLaunch], available && ready)
	}
	a.renderPhone(busy)
	// Native tab navigation follows child z-order, not painted coordinates.
	order := []int{idProfiles, idConnect, idAdvanced, idRemove, idServices, idOpen, idCopy, idRefresh, idPhonePrivacy, idAdd, idImport}
	switch a.page {
	case "add":
		order = []int{idBack, idCode, idSubmit}
	case "advanced":
		order = []int{idBack, idForwards, idSave}
	case "launch":
		order = []int{idBack, idKind, idUsername, idAuth, idIdentity, idPickIdentity, idLaunch}
	case "phone":
		order = []int{idBack, idPhonePickADB, idPhoneDevices, idPhoneRefreshDevices, idPhoneScan, idPhoneSearch, idPhoneAudit, idPhonePackages, idPhoneDetails, idPhoneDisable, idPhoneRestore, idPhoneUninstall}
	case "phone-audit":
		order = []int{idBack, idPhoneDetails}
	}
	previous := uintptr(0)
	for _, id := range order {
		setWindowPos.Call(a.controls[id], previous, 0, 0, 0, 0, 0x13)
		previous = a.controls[id]
	}
	a.layout()
}

func (a *application) work(label string, fn func() error, success func()) {
	if a.working || a.closing {
		return
	}
	a.working = true
	a.workingText = label
	a.setNotice("")
	a.render()
	go func() {
		err := fn()
		a.post(func() {
			a.working = false
			a.workingText = ""
			if a.closing {
				return
			}
			a.apply(a.controller.Snapshot())
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					a.setNotice(err.Error())
				}
			} else if success != nil {
				success()
			}
			a.render()
		})
	}()
}

func (a *application) command(id, event int) {
	if a.closing {
		return
	}
	if (id == idCode || id == idUsername) && event == 0x300 {
		a.render()
		return
	}
	if (id == idKind || id == idAuth) && event == 1 {
		if id == idKind && a.launchKind() != "ssh" {
			a.clearIdentity()
			sendMessage.Call(a.controls[idAuth], 0x14e, 0, 0)
		}
		if id == idAuth && !a.customIdentity() {
			a.clearIdentity()
		}
		a.render()
		return
	}
	// Dialog navigation and synthetic commands must honor the same disabled
	// state as mouse clicks, including while a worker or disconnect is pending.
	if h := a.controls[id]; h != 0 {
		ok, _, _ := isWindowEnabled.Call(h)
		if ok == 0 {
			return
		}
	}
	if a.phoneCommand(id, event) {
		return
	}
	if id == idServices {
		if event == 1 {
			a.render()
		}
		if event == 2 {
			a.openService()
		}
		return
	}
	if id == idProfiles && event == 1 {
		if a.page != "home" {
			return
		}
		i, _, _ := sendMessage.Call(a.controls[idProfiles], 0x188, 0, 0)
		if int32(i) >= 0 && int(i) < len(a.snapshot.Profiles) {
			name := a.snapshot.Profiles[i].Name
			a.work("正在切换连接…", func() error { return a.controller.Select(name) }, nil)
		}
		return
	}
	if event != 0 {
		return
	}
	switch id {
	case 2: // Escape/IDCANCEL generated by dialog navigation
		if a.page != "home" && !a.working {
			a.goHome()
		}
	case 1: // Enter follows the current page's primary action.
		focus, _, _ := getFocus.Call()
		focusID, _, _ := getControlID.Call(focus)
		a.command(a.primaryAction(int(focusID)), 0)
	case idAdd:
		if a.working || a.snapshot.Active != "" {
			return
		}
		a.page = "add"
		a.setNotice("")
		a.render()
		a.focus(idCode)
	case idBack:
		a.goHome()
	case idSubmit:
		code := strings.TrimSpace(textOf(a.controls[idCode], 16384))
		a.work("正在添加连接…", func() error { return a.controller.Claim(a.ctx, code) }, func() {
			setText(a.controls[idCode], "")
			a.page = "home"
			a.work("正在连接…", func() error { return a.controller.Connect(a.ctx) }, nil)
		})
	case idImport:
		if a.working || a.snapshot.Active != "" {
			return
		}
		path, err := pickConfig(a.hwnd)
		if err != nil {
			a.setNotice("无法打开文件选择器")
			a.render()
			return
		}
		if path == "" {
			return
		}
		a.work("正在导入…", func() error {
			f, err := os.Open(path)
			if err != nil {
				return desktop.ErrImport
			}
			defer f.Close()
			data, err := io.ReadAll(io.LimitReader(f, client.MaxConfSize+1))
			defer clear(data)
			if err != nil || len(data) > client.MaxConfSize {
				return desktop.ErrImport
			}
			return a.controller.Import(data)
		}, func() {
			a.goHome()
			a.setNotice("配置已导入，在高级设置中添加服务转发后即可连接。")
		})
	case idConnect:
		if a.snapshot.Active != "" {
			// Cancellation must not wait behind a blocked connection worker.
			a.disconnecting = true
			a.render()
			go func() {
				a.controller.Disconnect()
				a.post(func() { a.disconnecting = false; a.apply(a.controller.Snapshot()) })
			}()
			return
		}
		a.work("正在连接…", func() error { return a.controller.Connect(a.ctx) }, nil)
	case idRefresh:
		a.work("正在刷新…", func() error { return a.controller.RefreshServices(a.ctx) }, func() { a.toast("服务已刷新") })
	case idRemove:
		if a.working || a.snapshot.Active != "" || a.snapshot.Selected == "" {
			return
		}
		answer, _, _ := messageBox.Call(a.hwnd, uintptr(unsafe.Pointer(utf("删除这台电脑保存的连接？"))), uintptr(unsafe.Pointer(utf("删除连接"))), 0x124)
		if answer == 6 {
			name := a.snapshot.Selected
			a.work("正在删除…", func() error { return a.controller.Remove(name) }, func() { a.toast("已删除本机连接") })
		}
	case idAdvanced:
		name := a.snapshot.Selected
		var lines []string
		a.work("正在读取设置…", func() error {
			fs, err := a.controller.ManualForwards(name)
			for _, f := range fs {
				lines = append(lines, f.String())
			}
			return err
		}, func() {
			a.page = "advanced"
			setText(a.controls[idForwards], strings.Join(lines, "\r\n"))
			a.focus(idForwards)
		})
	case idSave:
		var fs []client.Forward
		for _, line := range strings.Split(textOf(a.controls[idForwards], 16384), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			f, err := client.ParseForward(line)
			if err != nil {
				a.setNotice("转发格式有误，请检查地址和端口")
				a.render()
				return
			}
			fs = append(fs, f)
		}
		name := a.snapshot.Selected
		a.work("正在保存…", func() error { return a.controller.SaveManualForwards(name, fs) }, func() { a.goHome(); a.toast("设置已保存") })
	case idOpen:
		a.openService()
	case idCopy:
		if s, ok := a.selectedService(); ok && a.snapshot.State == desktop.StateConnected {
			if copyText(a.hwnd, s.LocalAddress) != nil {
				a.setNotice("复制失败，请稍后重试")
			} else {
				a.toast("已复制本机服务地址")
			}
			a.render()
		}
	case idLaunch:
		a.launch(a.launchService, a.launchKind(), strings.TrimSpace(textOf(a.controls[idUsername], 64)))
	case idPickIdentity:
		path, err := pickIdentity(a.hwnd)
		if err != nil {
			a.setNotice("无法打开文件选择器")
			a.render()
			return
		}
		if path == "" {
			return
		}
		if err := ValidateSSHIdentityFile(path); err != nil {
			a.setNotice(err.Error())
			a.render()
			return
		}
		a.identityFile = path
		setText(a.controls[idIdentity], path)
		a.setNotice("")
		a.render()
		a.focus(idLaunch)
	}
}

func (a *application) primaryAction(focusID int) int {
	if focusID == idBack && a.page != "home" {
		return idBack
	}
	switch a.page {
	case "add":
		return idSubmit
	case "advanced":
		return idSave
	case "launch":
		if focusID == idPickIdentity {
			return idPickIdentity
		}
		return idLaunch
	case "phone":
		return a.phonePrimaryAction(focusID)
	case "phone-audit":
		return 0
	default:
		switch focusID {
		case idServices, idOpen:
			return idOpen
		case idAdd, idImport, idAdvanced, idRemove, idCopy, idRefresh, idPhonePrivacy:
			return focusID
		}
		if a.snapshot.Selected == "" {
			return idAdd
		}
		return idConnect
	}
}

func (a *application) goHome() {
	if a.working {
		return
	}
	setText(a.controls[idCode], "")
	setText(a.controls[idUsername], "")
	a.clearIdentity()
	sendMessage.Call(a.controls[idAuth], 0x14e, 0, 0)
	a.launchService = desktop.Service{}
	a.page = "home"
	a.setNotice("")
	a.render()
}
func (a *application) customIdentity() bool {
	i, _, _ := sendMessage.Call(a.controls[idAuth], 0x147, 0, 0)
	return int32(i) == 1
}
func (a *application) clearIdentity() {
	a.identityFile = ""
	setText(a.controls[idIdentity], "")
}
func (a *application) selectedService() (desktop.Service, bool) {
	i, _, _ := sendMessage.Call(a.controls[idServices], 0x188, 0, 0)
	if int32(i) >= 0 && int(i) < len(a.snapshot.Services) {
		return a.snapshot.Services[i], true
	}
	return desktop.Service{}, false
}
func (a *application) selectedServiceID() string {
	if s, ok := a.selectedService(); ok {
		return s.ID
	}
	return ""
}
func (a *application) openService() {
	if a.snapshot.State != desktop.StateConnected || a.working || a.snapshot.Busy || a.disconnecting {
		return
	}
	s, ok := a.selectedService()
	if !ok {
		return
	}
	if s.Kind == "udp" {
		a.command(idCopy, 0)
		return
	}
	if s.Kind == "ssh" || s.Kind == "tcp" {
		a.launchService = s
		a.clearIdentity()
		sendMessage.Call(a.controls[idAuth], 0x14e, 0, 0)
		a.page = "launch"
		a.setNotice("")
		index := uintptr(0)
		if s.Kind == "ssh" {
			index = 3
		}
		sendMessage.Call(a.controls[idKind], 0x14e, index, 0)
		a.render()
		if s.Kind == "ssh" {
			a.focus(idUsername)
		}
		return
	}
	a.launch(s, s.Kind, "")
}
func (a *application) launchKind() string {
	i, _, _ := sendMessage.Call(a.controls[idKind], 0x147, 0, 0)
	kinds := []string{"http", "https", "rdp", "ssh"}
	if int32(i) >= 0 && int(i) < len(kinds) {
		return kinds[i]
	}
	return ""
}
func (a *application) launch(s desktop.Service, kind, username string) {
	if a.snapshot.State != desktop.StateConnected {
		return
	}
	// A service may disappear during revocation/reconnection. A stale page
	// must not launch a listener that no longer belongs to this connection.
	found := false
	for _, live := range a.snapshot.Services {
		if live.ID == s.ID && live.LocalAddress == s.LocalAddress {
			found = true
			break
		}
	}
	if !found {
		a.goHome()
		a.setNotice("服务已更新，请重新选择")
		a.render()
		return
	}
	file, args, err := launchTarget(kind, s.LocalAddress, username)
	if err != nil {
		a.setNotice("请输入有效的 SSH 用户名")
		a.render()
		return
	}
	if kind == "rdp" || kind == "ssh" {
		system, err := windows.GetSystemDirectory()
		if err != nil {
			a.setNotice("无法找到系统客户端")
			a.render()
			return
		}
		file = filepath.Join(system, file)
		if _, err := os.Stat(file); err != nil {
			a.setNotice("系统未安装此客户端，可复制地址使用其他应用")
			a.render()
			return
		}
		if kind == "ssh" {
			identity := ""
			if a.customIdentity() {
				identity = a.identityFile
			}
			file, args, err = sshTerminalCommandWithIdentity(system, s.LocalAddress, username, identity)
			if err != nil {
				if errors.Is(err, errSSHIdentityFile) {
					a.setNotice(err.Error())
				} else {
					a.setNotice("无法打开系统终端，可复制地址后手动连接")
				}
				a.render()
				return
			}
		}
	}
	var parameters *uint16
	if args != "" {
		parameters = utf(args)
	}
	r, _, _ := shellExecute.Call(a.hwnd, uintptr(unsafe.Pointer(utf("open"))), uintptr(unsafe.Pointer(utf(file))), uintptr(unsafe.Pointer(parameters)), 0, 1)
	if r <= 32 {
		a.setNotice("无法打开应用，可复制地址后手动连接")
	} else {
		a.toast("已交给系统客户端打开")
		if kind == "ssh" {
			a.toast("已打开 SSH 终端，请在终端中完成登录")
		}
		setText(a.controls[idUsername], "")
		a.clearIdentity()
		sendMessage.Call(a.controls[idAuth], 0x14e, 0, 0)
		a.page = "home"
	}
	a.render()
}

func (a *application) paint() {
	var ps paintStruct
	dc, _, _ := beginPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))
	defer endPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))
	if dc == 0 {
		return
	}
	a.paintContents(dc)
}

func (a *application) paintContents(dc uintptr) {
	var r rect
	getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&r)))
	fillRect.Call(dc, uintptr(unsafe.Pointer(&r)), a.white)
	side := rect{0, 0, a.s(224), r.bottom}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&side)), a.soft)
	line := rect{a.s(223), 0, a.s(224), r.bottom}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&line)), a.border)
	ink, muted := color(29, 43, 35), color(103, 119, 109)
	write := func(text string, x, y, w, h int32, font, c uintptr) {
		paintText(dc, text, rect{a.s(x), a.s(y), a.s(x + w), a.s(y + h)}, font, c, 0x10|0x8000)
	}
	box := func(x, y, w, h int32, brush uintptr) {
		rounded(dc, rect{a.s(x), a.s(y), a.s(x + w), a.s(y + h)}, brush, a.s(14))
	}
	box(24, 30, 38, 38, a.green)
	paintText(dc, "L", rect{a.s(24), a.s(30), a.s(62), a.s(68)}, a.brandFont, color(255, 255, 255), 0x1|0x4|0x20)
	write("懒狼", 74, 25, 126, 34, a.brandFont, ink)
	write("LazyWolf", 75, 62, 125, 21, a.smallFont, muted)
	write("连接", 26, 108, 170, 22, a.smallFont, muted)
	x, w := int32(260), a.width-296
	switch a.page {
	case "phone", "phone-audit":
		a.paintPhone(dc)
	case "home":
		f := a.homeLayout()
		if a.snapshot.Selected != "" {
			box(x-20, f.cardTop, w+40, f.cardHeight, a.soft)
			paintText(dc, displayProfile(a.snapshot.Selected), rect{a.s(x), a.s(f.title), a.s(x + w - 118), a.s(f.title + 44)}, a.titleFont, ink, 0x20|0x8000)
			badgeInk := color(104, 119, 111)
			badgeBrush := a.mutedBrush
			if a.snapshot.State == desktop.StateConnected {
				badgeInk = color(27, 112, 78)
				badgeBrush = a.tint
			}
			if a.snapshot.State == desktop.StateConnecting || a.snapshot.State == desktop.StateReconnecting || a.snapshot.State == desktop.StateStopping {
				badgeInk = color(145, 99, 28)
			}
			if a.snapshot.State == desktop.StateError || a.snapshot.State == desktop.StateOffline {
				badgeInk = color(163, 54, 48)
			}
			box(x, f.badge, 166, 28, badgeBrush)
			dotBrush, _, _ := createBrush.Call(badgeInk)
			box(x+12, f.badge+11, 7, 7, dotBrush)
			deleteObject.Call(dotBrush)
			write(stateText(a.snapshot.State), x+28, f.badge+2, 132, 23, a.smallFont, badgeInk)
			heading := "可用服务"
			if len(a.snapshot.Services) > 0 {
				heading += "  " + strconv.Itoa(len(a.snapshot.Services))
			}
			write(heading, x, f.heading, w-124, 27, a.strongFont, ink)
			if len(a.snapshot.Services) == 0 {
				box(x, f.list, w, f.listHeight, a.soft)
				empty, detail := "连接后显示服务", "网页、远程桌面和终端，都可以从这里打开。"
				switch a.snapshot.State {
				case desktop.StateConnected:
					empty, detail = "暂无可用服务", "请管理员为此连接授权服务。"
				case desktop.StateConnecting, desktop.StateReconnecting:
					empty, detail = "正在获取服务…", ""
				}
				if f.listHeight < 84 {
					write(empty, x+24, f.list+4, w-48, 22, a.strongFont, ink)
					write(detail, x+24, f.list+28, w-48, 22, a.smallFont, muted)
				} else {
					write(empty, x+24, f.list+min(31, max(8, (f.listHeight-60)/2)), w-48, 26, a.strongFont, ink)
					write(detail, x+24, f.list+min(74, f.listHeight-42), w-48, 36, a.smallFont, muted)
				}
			}
		} else {
			write("尚无连接", 28, 156, 162, 25, a.font, muted)
			box(x, f.emptyTop, w, f.emptyHeight, a.soft)
			write("添加第一个连接", x+24, f.emptyTitle, w-48, 48, a.titleFont, ink)
			write("粘贴连接码，或导入已有配置。", x+24, f.emptyText, w-48, 36, a.font, muted)
		}
	case "add":
		titleY, labelY, hintY := int32(83), int32(140), int32(325)
		if a.height < 590 {
			titleY, labelY, hintY = 60, 118, 277
		}
		write("添加连接", x, titleY, w, 44, a.titleFont, ink)
		write("粘贴管理员提供的完整连接码", x, labelY, w, 26, a.font, muted)
		hint := ""
		code := strings.TrimSpace(textOf(a.controls[idCode], 16384))
		if code != "" {
			if info, err := claimuri.Parse(code); err == nil {
				if target, err := url.Parse(info.URL); err == nil {
					hint = "连接到 " + target.Host
				}
			} else {
				hint = "请粘贴完整的 lazywolf:// 连接码"
			}
		}
		write(hint, x, hintY, w, 30, a.smallFont, muted)
	case "advanced":
		write("服务转发", x, 83, w, 44, a.titleFont, ink)
		write("领取的连接会自动添加服务，旧配置可在这里补充。", x, 141, w, 25, a.smallFont, muted)
		write("每行一条，例如 13389=10.66.67.2:3389", x, 169, w, 22, a.smallFont, muted)
	case "launch":
		f := a.launchLayout()
		title := "打开服务"
		if a.launchKind() == "ssh" {
			title = "连接终端"
		}
		write(title, x, f.title, w, 44, a.titleFont, ink)
		write(a.launchService.Name, x, f.service, w, 28, a.font, muted)
		if a.launchKind() == "ssh" {
			write("用户名", x, f.userLabel, w, 26, a.strongFont, ink)
			write("认证方式", x, f.authLabel, w, 26, a.strongFont, ink)
			write("密钥口令和登录提示会在终端中显示。", x, f.hint, w, 26, a.smallFont, muted)
		}
	}
	message := a.notice
	if message == "" && a.page != "phone" && a.page != "phone-audit" {
		message = a.snapshot.Message
	}
	if a.working && message == "" {
		message = a.workingText
	}
	if message == "" && a.page == "launch" && a.launchKind() == "ssh" {
		if !sshUser.MatchString(strings.TrimSpace(textOf(a.controls[idUsername], 64))) {
			message = "填写远程电脑的用户名后继续。"
		} else if a.customIdentity() && a.identityFile == "" {
			message = "选择要使用的私钥文件后继续。"
		}
	}
	if message == "暂未授权服务" && a.page == "home" && len(a.snapshot.Services) == 0 {
		message = ""
	}
	if message != "" {
		if a.toastTimer != 0 {
			box(x, a.height-42, w, 32, a.tint)
			write(message, x+12, a.height-38, w-24, 26, a.smallFont, color(27, 112, 78))
		} else {
			write(message, x, a.height-38, w, 30, a.smallFont, muted)
		}
	}
}

func displayProfile(name string) string {
	if name == "home" {
		return "我的连接"
	}
	if strings.HasPrefix(name, "home-") {
		return "连接 " + strings.TrimPrefix(name, "home-")
	}
	return name
}
func stateText(s string) string {
	switch s {
	case desktop.StateConnecting:
		return "正在连接…"
	case desktop.StateConnected:
		return "已连接"
	case desktop.StateReconnecting:
		return "正在重新连接…"
	case desktop.StateOffline:
		return "暂时无法连接"
	case desktop.StateStopping:
		return "正在断开…"
	case desktop.StateError:
		return "连接未完成"
	default:
		return "未连接"
	}
}

func (a *application) draw(d *drawItem) {
	if d.controlType == 3 {
		a.drawComboItem(d)
		return
	}
	box := d.bounds
	ink := color(27, 43, 34)
	muted := color(102, 116, 108)
	id := int(d.controlID)
	background := a.white
	if id == idProfiles || id == idAdd || id == idImport || id == idConnect || id == idAdvanced || id == idRemove || id == idPhonePrivacy {
		background = a.soft
	}
	fillRect.Call(d.dc, uintptr(unsafe.Pointer(&box)), background)
	if d.controlType == 4 { // ODT_BUTTON
		primary := id == idConnect || id == idSubmit || id == idSave || id == idLaunch || id == idOpen || id == idAdd || id == idPhoneScan || (id == idPhonePrivacy && strings.HasPrefix(a.page, "phone"))
		brush := a.white
		if primary {
			brush = a.green
			ink = color(255, 255, 255)
		}
		if id == idRemove {
			brush = background
			ink = muted
		}
		if d.state&4 != 0 {
			brush = a.mutedBrush
			ink = muted
		}
		if d.state&1 != 0 && d.state&4 == 0 {
			brush = a.tint
			if primary {
				brush = a.darkGreen
			} else {
				ink = color(27, 43, 34)
			}
		}
		if !primary && id != idRemove {
			rounded(d.dc, box, a.border, a.s(12))
			box.left++
			box.top++
			box.right--
			box.bottom--
		}
		rounded(d.dc, box, brush, a.s(12))
		paintText(d.dc, textOf(d.hwnd, 100), box, a.strongFont, ink, 0x1|0x4|0x20)
		if d.state&0x10 != 0 {
			box.left += a.s(4)
			box.top += a.s(4)
			box.right -= a.s(4)
			box.bottom -= a.s(4)
			drawFocusRect.Call(d.dc, uintptr(unsafe.Pointer(&box)))
		}
		return
	}
	if d.controlType != 2 || d.itemID == 0xffffffff {
		return
	}
	if id == idPhonePackages {
		a.drawPhonePackage(d)
		return
	}
	selected := d.state&1 != 0
	box.left += a.s(2)
	box.top += a.s(3)
	box.right -= a.s(2)
	box.bottom -= a.s(3)
	if selected {
		rounded(d.dc, box, a.border, a.s(12))
		box.left++
		box.top++
		box.right--
		box.bottom--
		brush := a.tint
		if id == idProfiles {
			brush = a.white
		}
		rounded(d.dc, box, brush, a.s(12))
		accent := rect{box.left + a.s(1), box.top + a.s(14), box.left + a.s(4), box.bottom - a.s(14)}
		rounded(d.dc, accent, a.green, a.s(3))
	} else if id == idServices {
		rounded(d.dc, box, a.soft, a.s(12))
	}
	box.left += a.s(14)
	box.right -= a.s(12)
	if d.controlID == idProfiles && int(d.itemID) < len(a.snapshot.Profiles) {
		p := a.snapshot.Profiles[d.itemID]
		title := displayProfile(p.Name)
		sub := "已保存"
		if p.Running {
			sub = "正在使用"
		}
		if p.Invalid {
			sub = "需要重新导入"
		}
		top := box
		top.top += max(a.s(1), (box.bottom-box.top-a.s(49))/2)
		titleHeight := min(a.s(24), (box.bottom-top.top)/2)
		top.bottom = top.top + titleHeight
		paintText(d.dc, title, top, a.strongFont, ink, 0x20|0x8000)
		top.top += titleHeight + a.s(1)
		top.bottom = box.bottom
		paintText(d.dc, sub, top, a.smallFont, muted, 0x20|0x8000)
	} else if d.controlID == idServices && int(d.itemID) < len(a.snapshot.Services) {
		s := a.snapshot.Services[d.itemID]
		iconSize := min(a.s(44), box.bottom-box.top-a.s(10))
		iconTop := box.top + (box.bottom-box.top-iconSize)/2
		icon := rect{box.left, iconTop, box.left + iconSize, iconTop + iconSize}
		rounded(d.dc, icon, a.white, a.s(10))
		kind := map[string]string{"http": "网页", "https": "网页", "ssh": "终端", "rdp": "桌面", "tcp": "TCP", "udp": "UDP"}[s.Kind]
		paintText(d.dc, kind, icon, a.smallFont, color(27, 112, 78), 0x1|0x4|0x20)
		box.left += a.s(58)
		top := box
		top.top += max(a.s(1), (box.bottom-box.top-a.s(55))/2)
		titleHeight := min(a.s(26), (box.bottom-top.top)/2)
		top.bottom = top.top + titleHeight
		paintText(d.dc, s.Name, top, a.strongFont, ink, 0x20|0x8000)
		top.top += titleHeight + a.s(3)
		top.bottom = box.bottom
		paintText(d.dc, s.LocalAddress, top, a.smallFont, muted, 0x20|0x8000)
	}
	if d.state&0x10 != 0 {
		drawFocusRect.Call(d.dc, uintptr(unsafe.Pointer(&d.bounds)))
	}
}

//go:build windows

// Package desktopui implements the Windows desktop without a web runtime.
package desktopui

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/client"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
	"lazywolf/internal/rolemaintenance"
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
	idHostFile     = 113
	idForwards     = 114
	idSave         = 115
	idUsername     = 116
	idLaunch       = 117
	idKind         = 118
	idAuth         = 119
	idIdentity     = 120
	idPickIdentity = 121
	idStartup      = 122
	idUpdate       = 123
	idShare        = 132
	idClearInvite  = 133
	idManual       = 130
	idHostAction   = 131
	// Top-level sidebar navigation. idUpdate doubles as the sidebar entry and
	// idUpdateAction is the primary action inside the update page.
	idNavHome           = 320
	idUpdateAction      = 321
	idNavLicenses       = 322
	idLicenseProject    = 323
	idLicenseThirdParty = 324
	idLicenseText       = 325
)

const (
	invitePasteHint = "在另一台电脑的「懒狼管理」复制邀请，粘贴到这里。"
	connectLabel    = "连接"
	submitLabel     = "连接"
	refreshHint     = "重新获取应用列表，会短暂重连。"
	addressCopied   = "已复制本机应用地址"
)

type application struct {
	hwnd                                          uintptr
	posted                                        atomic.Uintptr
	restarting                                    atomic.Bool
	controller                                    *desktop.Controller
	ctx                                           context.Context
	cancel                                        context.CancelFunc
	queueMu                                       sync.Mutex
	queue                                         []func()
	controls                                      map[int]uintptr
	snapshot                                      desktop.Snapshot
	access                                        accessView
	minimized                                     bool
	wasInactive                                   bool
	page                                          string
	share                                         shareView
	roles                                         localRoles
	notice                                        string
	workingText                                   string
	tips                                          *tooltipManager
	working, closing, disconnecting, hidden, dark bool
	dpi                                           int32
	font, smallFont, titleFont, brandFont         uintptr
	strongFont, cardFont                          uintptr
	kumo                                          kumoPalette
	fontFace                                      string
	width, height                                 int32
	launchService                                 desktop.Service
	viewer                                        *browserView
	webChoice                                     *webChoice
	identityFile                                  string
	phone                                         phonePrivacyState
	startup                                       startupState
	update                                        updateState
	licenseTab                                    int
	purpose                                       purposeView
	purposeWatch                                  *purposeSubscription
	publish                                       publishView
	fromPublish                                   bool
}

// All native controls and UI state belong to the locked message-loop thread.
// Background work only posts closures; no Go pointer crosses PostMessage.
var current *application
var windowProc = syscall.NewCallback(dispatchWindow)

// Run opens one desktop window. It never auto-connects a saved profile.
func Run(dataDir string) error { return run(dataDir, false, nil) }

func RunManaged(dataDir, sshID string) error {
	return runWindow(dataDir, false, nil, true, sshID, false)
}

func ToggleManaged(dataDir string) error {
	return runWindow(dataDir, false, nil, true, "", true)
}

// ReportStartupError is shown only after the user launches the application.
// Do not include raw paths, keys or pasted input in the native error dialog.
func ReportStartupError() {
	messageBox.Call(0, uintptr(unsafe.Pointer(utf("无法打开懒狼。请确认当前 Windows 账户可以访问连接数据目录，然后重试。"))), uintptr(unsafe.Pointer(utf("懒狼"))), 0x10)
}

func run(dataDir string, hidden bool, inspect func(*application) error) error {
	return runWindow(dataDir, hidden, inspect, false, "", false)
}

func runWindow(dataDir string, hidden bool, inspect func(*application) error, managed bool, sshID string, toggle bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if current != nil {
		return errors.New("客户端窗口已打开")
	}
	class := "LazyWolfDesktopWindow"
	var gate *windowGate
	if !hidden {
		var err error
		gate, err = claimWindow(dataDir, toggle, sshID)
		if err != nil || gate == nil {
			return err
		}
		defer gate.release()
		class = gate.class
	}
	if setDPIAware.Find() == nil {
		setDPIAware.Call(^uintptr(3))
	} // PER_MONITOR_AWARE_V2
	a := &application{controls: make(map[int]uintptr), page: "home", dpi: 96, hidden: hidden, dark: systemPrefersDark()}
	if !hidden {
		a.startup = startupState{data: dataDir, lookup: clientsvc.Managed, read: clientsvc.CurrentDesktop}
		defer a.stopWatch()
	}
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
	// Prefer the embedded LazyWolf icon (go-winres RT_GROUP_ICON id 1); fall back to the stock app icon.
	iconBig, _, _ := loadImage.Call(instance, 1, 1, 0, 0, 0x8040) // IMAGE_ICON, LR_DEFAULTSIZE|LR_SHARED
	if iconBig == 0 {
		iconBig, _, _ = loadIcon.Call(instance, 1)
	}
	if iconBig == 0 {
		iconBig, _, _ = loadIcon.Call(0, 32512)
	}
	iconSmall, _, _ := loadImage.Call(instance, 1, 1, 16, 16, 0x8000) // LR_SHARED
	if iconSmall == 0 {
		iconSmall = iconBig
	}
	wc := windowClass{proc: windowProc, instance: instance, cursor: cursor, icon: iconBig, name: utf(class), smallIcon: iconSmall}
	wc.size = uint32(unsafe.Sizeof(wc))
	atom, _, e := registerClass.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 && e != syscall.Errno(1410) {
		return errors.New("无法创建窗口")
	}
	a.hwnd, _, _ = createWindow.Call(0x10000, uintptr(unsafe.Pointer(wc.name)), uintptr(unsafe.Pointer(utf(desktopBrand))), 0x00cf0000|0x02000000, 0x80000000, 0x80000000, 960, 700, 0, 0, instance, 0)
	if a.hwnd == 0 {
		return errors.New("无法创建窗口")
	}
	// Ensure the taskbar and title bar pick up the brand icon even if the class was already registered.
	sendMessage.Call(a.hwnd, 0x80, 1, iconBig)   // WM_SETICON ICON_BIG
	sendMessage.Call(a.hwnd, 0x80, 0, iconSmall) // WM_SETICON ICON_SMALL
	applyImmersiveDarkTitlebar(a.hwnd, a.dark)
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
	a.syncChildThemes()
	if tips, err := newTooltipManager(a.hwnd, a.dpi); err == nil {
		a.tips = tips
		for _, tip := range []struct {
			id   int
			text string
		}{
			{idRefresh, refreshHint},
			{idBrowserInsert, "把文字填入网页中选中的输入框。"},
			{idBrowserDelete, "在网页输入框中退格一次。"},
			{idDashboardPreview, "在列表旁预览当前看板，点画面可放大。"},
			{idWebPick, "仅这次换个浏览器打开，不更改系统默认设置。"},
			{idAdvanced, "设置开机自动连接、查看用途或管理本机连接。"},
			{idPurpose, "查看当前用途，或向管理员申请切换。"},
			{idShare, "把这台电脑上的应用分享给当前网络，由管理员批准。"},
			{idAdd, "断开当前连接后可添加其他网络。"},
			{idUpdate, "检查客户端更新，或查看新版是否待启用。"},
			{idNavLicenses, "离线查看懒狼许可和第三方版权声明。"},
			{idLocalRoles, "查看或卸载这台电脑上的家庭主机和独立中继。"},
			{idCreateNetwork, "单独管理本机的网络，与已加入的网络相互独立。"},
			{idPublishRead, "重新检测本机应用并获取审批结果。"},
			{idStartup, "由 Windows 在开机时自动连接，关闭窗口不会断开。"},
			{idRemove, "仅从这台电脑移除连接记录，不会撤销服务器上的设备。"},
			{idPickIdentity, "仅在本次连接终端时引用此私钥文件，懒狼不会保存私钥。"},
			{idPhonePrivacy, "用数据线整理或停用手机预装应用，无需连接 VPN。"},
			{idPhoneRefreshDevices, "重新查找已开启 USB 调试的手机。"},
			{idPhoneScan, "读取所选手机上的应用列表，不会修改任何应用。"},
			{idPhoneAudit, "查看应用版本、权限和静态联网线索。"},
			{idPhoneDisable, "停用所选应用（确认前会核对状态，之后可随时恢复）。"},
			{idPhoneRestore, "恢复之前停用或卸载的应用（已清除的数据无法找回）。"},
			{idPhoneUninstall, "从当前手机桌面卸载应用（系统预装保留出厂包，可恢复）。"},
			{idPhonePickADB, "未自动找到调试工具时，手动选择本机已有的 adb.exe。"},
		} {
			_ = tips.Add(a.controls[tip.id], tip.text)
		}
	}
	a.apply(a.controller.Snapshot())
	if managed && a.startup.name == "" {
		if view, e := clientsvc.CurrentDesktop(); e == nil {
			a.attachBackground(view.Profile)
			a.apply(a.controller.Snapshot())
		} else if exe, err := os.Executable(); err == nil && clientsvc.InterruptedUpdateImage(exe) {
			if id, err := clientsvc.UpdateProfile(); err == nil {
				a.attachBackground(id)
				a.apply(a.controller.Snapshot())
			}
			a.setNotice("上次更新尚未完成。")
		} else {
			a.setNotice("暂时无法读取开机连接，请从托盘查看状态")
		}
	}
	if managed && a.startup.name != "" && !a.managed() {
		if err := a.controller.Select(a.startup.name); err == nil {
			a.apply(a.controller.Snapshot())
		}
	}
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
		a.checkAccess()
		if sshID != "" {
			a.showAfterCheck(sshID)
		}
		showWindow.Call(a.hwnd, 5)
		updateWindow.Call(a.hwnd)
		gate.release()
		if sshID == "" {
			a.resumeInterruptedUpdate(managed || a.managed())
		}
	}
	var m message
	for {
		r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		// A focused edit can consume mouse wheel messages even when the
		// pointer is over the remote page. Route those to the page first.
		if m.id == 0x20a && a.viewer != nil && m.hwnd != a.hwnd {
			if delta := int(int16(m.wparam >> 16)); delta != 0 && a.browserPointer(m.lparam, -delta) {
				continue
			}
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
	case wmMainShow, wmMainToggle, wmMainSSH:
		return a.recallWindow(h, msg, w, l)
	case 0x1c: // WM_ACTIVATEAPP: settings may have changed in another window.
		resume := a.wasInactive && w != 0 && !a.minimized && a.page == "home" && a.viewer == nil
		a.wasInactive = w == 0
		if w != 0 && a.hwnd != 0 && a.showingRoles() && !a.hidden {
			a.refreshRoles()
		}
		if w != 0 && a.page == "share" && !a.hidden && !a.closing {
			a.refreshShare(true)
		}
		if resume && a.hwnd != 0 && !a.hidden && !a.closing && !a.working {
			if enabled, _, _ := isWindowEnabled.Call(a.hwnd); enabled != 0 {
				a.checkAccess()
			}
		} else if w != 0 && a.hwnd != 0 && !a.closing && !a.working && (a.refreshStartup() || a.managed()) {
			a.reloadBackground()
		}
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
			restore := a.minimized && w != 1
			a.minimized = w == 1
			if a.minimized && a.access.pending != nil {
				a.access.pending.open = ""
			}
			if w == 1 && (a.previewing() || a.webChoice != nil) { // SIZE_MINIMIZED
				a.webChoice = nil
				a.dismissPreview()
				a.render()
			} else {
				a.layout()
			}
			if restore {
				a.checkAccess()
			}
		}
		return 0
	case 0x24: // WM_GETMINMAXINFO
		mm := (*minMaxInfo)(nativeMemory(l))
		mm.minTrack = point{a.s(780), a.s(620)}
		if work, ok := windowWorkArea(h); ok {
			mm.minTrack, _ = windowSizeWithin(work, mm.minTrack)
		}
		return 0
	case 0x1a: // WM_SETTINGCHANGE: follow Windows Light/Dark mode dynamically
		if nextDark := systemPrefersDark(); nextDark != a.dark {
			a.dark = nextDark
			applyImmersiveDarkTitlebar(a.hwnd, a.dark)
			a.graphics()
			a.syncChildThemes()
			invalidateRect.Call(a.hwnd, 0, 1)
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
		if a.viewer != nil {
			a.browserPointer(l, 0)
			return 0
		}
		if a.focusPhoneSearchAt(point{int32(int16(l & 0xffff)), int32(int16((l >> 16) & 0xffff))}) {
			return 0
		}
	case 0x20a: // WM_MOUSEWHEEL: screen coordinates, unlike WM_LBUTTONDOWN.
		if delta := int(int16(w >> 16)); a.viewer != nil && delta != 0 && a.browserPointer(l, -delta) {
			return 0
		}
	case 0x2b: // WM_DRAWITEM
		a.draw((*drawItem)(nativeMemory(l)))
		return 1
	case 0xf: // WM_PAINT
		a.paint()
		return 0
	case 0x318: // WM_PRINTCLIENT, also used by isolated rendering acceptance
		if a.viewer == nil {
			a.paintContents(w)
		}
		return 0
	case 0x14: // background painted by WM_PAINT
		return 1
	case 0x133, 0x134, 0x138: // edit/listbox/static colors
		setTextColor.Call(w, a.kumo.textDefault)
		if l == a.controls[idPhoneSearch] {
			if searchEnabled, _, _ := isWindowEnabled.Call(l); searchEnabled == 0 {
				setTextColor.Call(w, a.kumo.textInactive)
				setBKColor.Call(w, a.kumo.recessedColor)
				return a.kumo.recessed
			}
		}
		if l == a.controls[idProfiles] {
			setBKColor.Call(w, a.kumo.elevatedColor)
			return a.kumo.elevated
		}
		if l == a.controls[idServices] || l == a.controls[idPhonePackages] || l == a.controls[idPublishList] {
			setBKColor.Call(w, a.kumo.canvasColor)
			return a.kumo.canvas
		}
		if l == a.controls[idPhoneDetails] {
			setBKColor.Call(w, a.kumo.baseColor)
			return a.kumo.base
		}
		setBKColor.Call(w, a.kumo.controlColor)
		return a.kumo.control
	case 0x10: // WM_CLOSE
		if a.page == "roles" && a.working {
			a.setNotice("正在备份或卸载，请等操作结束后再关闭")
			a.render()
			return 0
		}
		if a.page == "share" && a.working {
			a.cancelShare()
			return 0
		}
		if a.update.installing {
			a.setNotice("请等更新完成后再关闭窗口")
			a.render()
			return 0
		}
		if !a.closing {
			a.closing = true
			a.closeBrowser()
			a.cancel()
			if a.managed() {
				a.setNotice("正在关闭窗口…")
			} else {
				a.setNotice("正在断开连接…")
			}
			a.render()
			go func() { a.controller.Close(); a.post(func() { a.posted.Store(0); destroyWindow.Call(h) }) }()
		}
		return 0
	case 0x2: // WM_DESTROY
		a.closeBrowser()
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
func (a *application) setNotice(message string) {
	a.notice = message
}
func (a *application) toast(message string) {
	a.setNotice(message)
	a.render()
}
func (a *application) releaseGraphics() {
	for _, h := range []uintptr{a.font, a.smallFont, a.titleFont, a.brandFont, a.strongFont, a.cardFont} {
		if h != 0 {
			deleteObject.Call(h)
		}
	}
	a.font, a.smallFont, a.titleFont, a.brandFont, a.strongFont, a.cardFont = 0, 0, 0, 0, 0, 0
	a.kumo.release()
}

func (a *application) syncChildThemes() {
	for _, id := range []int{idProfiles, idServices, idCode, idForwards, idPhonePackages, idPhoneDetails, idPublishList, idLicenseText} {
		if h := a.controls[id]; h != 0 {
			applyExplorerScrollTheme(h, a.dark)
		}
	}
}

func (a *application) graphics() {
	a.releaseGraphics()
	a.kumo = buildKumoPalette(a.dark)
	if a.fontFace == "" {
		a.fontFace = uiFontFace()
	}
	font := func(size, weight int32) uintptr {
		h, _, _ := createFont.Call(signed(-a.s(size)), 0, 0, 0, signed(weight), 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(utf(a.fontFace))))
		return h
	}
	a.font = font(14, 400)
	a.smallFont = font(12, 400)
	a.titleFont = font(24, 600)
	a.brandFont = font(19, 600)
	a.strongFont = font(14, 600)
	a.cardFont = font(17, 600)
	for id, h := range a.controls {
		sendMessage.Call(h, 0x30, a.font, 1)
		if id == idProfiles {
			sendMessage.Call(h, 0x1a0, 0, signed(a.s(64)))
		}
		if id == idServices {
			sendMessage.Call(h, 0x1a0, 0, signed(a.s(78)))
		}
		if id == idKind || id == idAuth || id == idPhoneDevices {
			resizeCombo(h, a.dpi)
		}
		if id == idPhonePackages {
			sendMessage.Call(h, 0x1a0, 0, signed(a.s(60)))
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
	}{
		{idNavHome, "连接"}, {idAdd, "粘贴邀请"}, {idImport, "导入配置"}, {idConnect, connectLabel}, {idAdvanced, "连接设置"},
		{idShare, "分享本机"}, {idClearInvite, "清空"}, {idHostAction, "打开懒狼管理"}, {idManual, "设置转发"},
		{idHostFile, "选择本地安装包"},
		{idHomeManager, "管理家庭主机"}, {idOpenRelay, "管理独立中继"},
		{idLocalRoles, "本机组件"}, {idCreateNetwork, "创建我的网络"}, {idRolesRefresh, "刷新"},
		{idRelaySettings, "管理连接模式"}, {idRemoveHost, "卸载家庭主机"}, {idRemoveRelay, "卸载独立中继"},
		{idStartup, "开机自动连接"}, {idRemove, "移除连接"}, {idOpen, "打开应用"}, {idCopy, "复制地址"},
		{idRefresh, "刷新"}, {idBack, "‹ 返回"}, {idSubmit, submitLabel}, {idSave, "保存设置"},
		{idLaunch, "打开应用"}, {idPickIdentity, "选择文件…"}, {idUpdate, "检查更新"}, {idUpdateAction, "检查更新"},
		{idNavLicenses, "开源许可"}, {idLicenseProject, "懒狼 · AGPL-3.0"}, {idLicenseThirdParty, "第三方声明"},
		{idBrowserInsert, "填入"}, {idBrowserDelete, "退格"}, {idBrowserRetry, "重试"},
		{idDashboardPreview, "快速预览"},
		{idWebPick, "换浏览器"}, {idChrome, "Chrome"}, {idEdge, "Edge"}, {idWebCancel, "取消"},
		{idPurpose, "查看与切换"}, {idPurposeRead, "刷新"}, {idPurposeHome, "申请连回家里"},
		{idPurposeOffice, requestAccessAndShare}, {idPurposeCancel, "撤回申请"},
		{idPublishRead, "重新检测"}, {idPublishAction, "下一步"}, {idPublishPurpose, "连接用途"},
	} {
		if err := makeControl(b.id, "BUTTON", b.text, 0xb, 0); err != nil {
			return err
		}
	}
	for _, id := range []int{idProfiles, idServices, idPublishList} {
		if err := makeControl(id, "LISTBOX", "", 0x200000|0x10|0x40|0x100|1, 0); err != nil {
			return err
		}
		height := int32(68)
		if id == idServices {
			height = 82
		}
		sendMessage.Call(a.controls[id], 0x1a0, 0, signed(a.s(height)))
	}
	for _, id := range []int{idCode, idForwards, idUsername, idBrowserText, idPublishName} {
		style := uintptr(0x80)
		limit := uintptr(64)
		if id == idCode {
			style = 0x80 | 0x20 // ES_AUTOHSCROLL | ES_PASSWORD: one-time invitations stay masked
			limit = 16384
		} else if id == idBrowserText {
			limit = browserTextLimit
		} else if id == idForwards {
			style = 0x4 | 0x40 | 0x1000 | 0x200000
			limit = 16384
		}
		if err := makeControl(id, "EDIT", "", style, 0); err != nil {
			return err
		}
		sendMessage.Call(a.controls[id], 0xc5, limit, 0)
	}
	if err := makeControl(idIdentity, "EDIT", "", 0x80|0x800, 0); err != nil {
		return err
	}
	sendMessage.Call(a.controls[idIdentity], 0xc5, 32767, 0)
	// Multiline, vertically scrollable and read-only. The notices exceed the
	// default EDIT limit, so keep the entire embedded text selectable.
	if err := makeControl(idLicenseText, "EDIT", "", 0x4|0x40|0x800|0x200000, 0); err != nil {
		return err
	}
	sendMessage.Call(a.controls[idLicenseText], 0xc5, 0, 0)
	sendMessage.Call(a.controls[idUsername], 0x1501, 1, uintptr(unsafe.Pointer(utf("远程电脑的用户名"))))
	sendMessage.Call(a.controls[idBrowserText], 0x1501, 1, uintptr(unsafe.Pointer(utf("先点网页输入框，再在这里打字"))))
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
	if a.viewer != nil && !a.previewing() {
		a.position(idBack, 16, 12, 80, 32)
		a.position(idBrowserRetry, (w-124)/2, h/2+32, 124, 40)
		a.position(idBrowserText, 28, h-43, max(40, w-232), 22)
		a.position(idBrowserInsert, w-182, h-51, 80, 38)
		a.position(idBrowserDelete, w-94, h-51, 78, 38)
		invalidateRect.Call(a.hwnd, 0, 0)
		return
	}
	home := a.homeLayout()
	x, rw := int32(260), w-296

	// Sidebar: brand on top, a stable navigation stack at the
	// bottom, and the saved connections under the "连接" entry.
	const navX, navW = int32(16), int32(192)
	side := a.sidebarGeometry()
	a.position(idNavHome, navX, side.homeY, navW, side.navH)
	a.position(idShare, navX, side.shareY, navW, side.navH)
	a.position(idPhonePrivacy, navX, side.phoneY, navW, side.navH)
	a.position(idUpdate, navX, side.updateY, 100, side.navH)
	a.position(idNavLicenses, navX+104, side.updateY, navW-104, side.navH)
	hasProfiles := len(a.snapshot.Profiles) > 0
	listBottom := side.listBottom
	if !hasProfiles {
		listBottom = side.shareY - 12
	}
	a.position(idProfiles, navX, side.listTop, navW, max(0, listBottom-side.listTop))
	sendMessage.Call(a.controls[idProfiles], 0x1a0, 0, signed(a.s(home.profileRow)))
	if hasProfiles {
		a.position(idAdd, navX, side.addY, navW, side.addH)
	}

	// Main content.
	a.position(idBack, x, 28, 80, 32)
	a.position(idConnect, x, home.connect, 128, home.connectHeight)
	a.position(idAdvanced, x+138, home.connect, 116, home.connectHeight)
	a.position(idHomeManager, x+rw-140, home.title, 140, 32)
	a.position(idRefresh, x+rw-72, home.heading-2, 72, 30)
	listWidth := rw
	if a.previewing() {
		listWidth -= home.previewWidth + 12
	}
	a.position(idServices, x, home.list, max(0, listWidth), home.listHeight)
	sendMessage.Call(a.controls[idServices], 0x1a0, 0, signed(a.s(home.serviceRow)))
	openWidth := min(int32(220), (rw-14)*3/5)
	a.position(idOpen, x, home.actions, openWidth, 42)
	a.position(idCopy, x+openWidth+12, home.actions, min(116, rw-openWidth-12), 42)
	a.position(idDashboardPreview, x+openWidth+12, home.actions, min(116, rw-openWidth-12), 42)
	if item, ok := a.selectedService(); ok && isOrdinaryWeb(item) {
		a.layoutWebChoices(x, home.actions, rw)
	}
	if a.page == "roles" {
		a.layoutRoles(x, rw)
	}
	if a.page == "settings" {
		a.position(idLocalRoles, x+rw-110, 26, 110, 34)
		a.layoutSettings(x, rw)
	}
	if a.page == "share" {
		primary := min(rw, 194)
		if a.share.offerLocal() {
			primary = min(primary, (rw-10)/2)
			a.position(idHostFile, x+primary+10, a.shareActionY(), min(146, rw-primary-10), 40)
		}
		a.position(idHostAction, x, a.shareActionY(), primary, 40)
	}
	if a.page == "purpose" {
		a.position(idPurposeRead, x+rw-104, 28, 104, 32)
		a.position(idPurposeHome, x, 252, 140, 40)
		officeX := x
		if a.purpose.allows(idPurposeHome) {
			officeX += 152
		}
		a.position(idPurposeOffice, officeX, 252, 140, 40)
		a.position(idPurposeCancel, x, 252, 140, 40)
	}
	if a.page == "update" {
		a.position(idUpdateAction, x, 208, 150, 42)
	}
	if a.page == "licenses" {
		a.position(idLicenseProject, x, 112, 144, 36)
		a.position(idLicenseThirdParty, x+154, 112, 112, 36)
		a.position(idLicenseText, x+12, 174, rw-24, h-218)
	}
	a.position(idCode, x+10, 174, max(80, rw-20), 30)
	a.position(idSubmit, x, 256, 160, 42)
	a.position(idClearInvite, x+172, 256, 96, 42)
	a.position(idForwards, x+10, 148, max(80, rw-20), max(60, h-264))
	a.position(idSave, x, h-108, 136, 42)
	f := a.launchLayout()
	a.position(idKind, x, f.kind, rw, 210)
	a.position(idUsername, x+10, f.user+8, max(80, rw-20), 18)
	a.position(idAuth, x, f.auth, rw, 160)
	a.position(idIdentity, x+10, f.identity+8, max(60, rw-144), 18)
	a.position(idPickIdentity, w-148, f.identity, 112, 34)
	a.position(idLaunch, x, f.action, 168, 40)
	if a.page == "launch" {
		a.position(idBack, x, f.back, 80, 30)
	}
	if a.page == "add" && h < 590 {
		a.position(idBack, x, 16, 80, 30)
		a.position(idCode, x+10, 147, max(80, rw-20), 30)
		a.position(idSubmit, x, 229, 160, 40)
		a.position(idClearInvite, x+172, 229, 96, 40)
	}
	if a.page == "home" && len(a.snapshot.Profiles) == 0 {
		a.layoutWelcome(x, rw, home)
	}
	a.layoutPhone()
	if a.page == "publish" {
		a.layoutPublish(x, rw)
	}
	invalidateRect.Call(a.hwnd, 0, 1)
}

type homeGeometry struct {
	cardTop, cardHeight, title, badge, connect, connectHeight, heading, list, listHeight, actions int32
	add, profileRow, serviceRow                                                                   int32
	emptyTop, emptyHeight, emptyTitle, emptyText, emptyActions                                    int32
	previewWidth                                                                                  int32
}

type sidebarGeometry struct {
	navH, homeY, shareY, phoneY, updateY, addY, addH, listTop, listBottom, sepY int32
}

func (a *application) sidebarGeometry() sidebarGeometry {
	navH, gap, margin := int32(40), int32(8), int32(16)
	if a.height < 520 {
		navH, gap, margin = 32, 4, 12
	}
	updateY := a.height - margin - navH
	phoneY := updateY - navH - gap
	shareY := phoneY - navH - gap
	homeY := int32(92)
	if a.height < 520 {
		homeY = 84
	}
	addH := int32(38)
	if a.height < 520 {
		addH = 32
	}
	addY := shareY - 10 - addH
	return sidebarGeometry{
		navH: navH, homeY: homeY, shareY: shareY, phoneY: phoneY, updateY: updateY,
		addY: addY, addH: addH,
		listTop: homeY + navH + 8, listBottom: addY - 8, sepY: shareY - 5,
	}
}

func (a *application) homeLayout() homeGeometry {
	// A high-DPI work area can clamp the window below its requested minimum.
	// Spend less space on margins before allowing lists to overlap actions.
	density := min(int32(230), max(int32(0), a.height-360))
	y := func(compact, normal int32) int32 { return compact + (normal-compact)*density/230 }
	f := homeGeometry{
		cardTop: y(8, 20), cardHeight: y(120, 148), title: y(14, 32), badge: y(56, 78),
		connect: y(88, 116), connectHeight: y(36, 42), heading: y(152, 200), list: y(186, 236),
		actions: a.height - y(88, 94), profileRow: y(44, 64),
		emptyTop: y(8, 24), emptyHeight: y(146, 168),
		emptyTitle: y(18, 44), emptyText: y(54, 80), emptyActions: y(100, 122),
	}
	f.listHeight = max(0, f.actions-f.list-y(12, 24))
	f.serviceRow = min(int32(80), max(int32(52), f.listHeight))
	if n := len(a.snapshot.Services); n > 0 {
		contentHeight := int32(n)*f.serviceRow + 2
		if a.previewing() {
			f.previewWidth = max(0, min(360, (a.width-308)/2))
			contentHeight = max(contentHeight, f.previewWidth*2/3+10)
		}
		f.listHeight = min(f.listHeight, contentHeight)
		f.actions = min(f.actions, f.list+f.listHeight+16)
	}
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
	if a.startup.attached != "" {
		s = desktop.Snapshot{Revision: s.Revision, Selected: a.startup.name, Profiles: []desktop.ProfileSummary{{Name: a.startup.name}}}
	}
	a.snapshot = s
	a.refreshStartup()
	a.overlayBackground()
	a.overlayAccess()
	s = a.snapshot
	if a.page == "launch" && !slices.Contains(s.Services, a.launchService) {
		a.goHome()
		a.setNotice("应用已更新，请重新选择")
	}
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
	if v := a.viewer; v != nil && !v.interrupted && a.browserUnavailable() != "" {
		v.interrupted = true
		a.failBrowser()
		return
	}
	a.render()
}
func (a *application) render() {
	a.checkPurposeWatch()
	a.checkPublishWatch()
	if a.webChoice != nil && !a.webChoiceCurrent() {
		a.webChoice = nil
	}
	if a.previewing() {
		item, ok := a.selectedService()
		if a.page != "home" || !ok || item != a.viewer.service || a.closing || a.disconnecting ||
			a.working || a.snapshot.Busy || a.browserUnavailable() != "" {
			a.dismissPreview()
		}
	} else if a.viewer != nil {
		a.renderBrowser()
		return
	}
	home := a.page == "home"
	if home && a.showingRoles() && a.roles.cancel == nil && (!a.hidden || !a.roles.ready) {
		a.refreshRoles()
	}
	busy := a.working || a.snapshot.Busy || a.closing || a.disconnecting
	active := a.snapshot.Active != ""
	managed := a.managed()
	joining := a.page == "add"
	hasProfiles := len(a.snapshot.Profiles) > 0
	code := strings.TrimSpace(textOf(a.controls[idCode], 16384))
	_, codeErr := claimuri.Parse(code)
	for id, h := range a.controls {
		if id >= idPhoneDevices && id <= idPhoneAudit || id >= idPublishList && id <= idPublishPurpose {
			// These controls have their own visibility pass. Hiding a focused
			// edit on every EN_CHANGE would disrupt live typing and selection.
			continue
		}
		show := false
		switch id {
		case idNavHome, idShare, idPhonePrivacy, idUpdate, idNavLicenses:
			show = true
		case idLicenseProject, idLicenseThirdParty, idLicenseText:
			show = a.page == "licenses"
		case idUpdateAction:
			show = a.page == "update" && (!a.update.needsReopen() || !active)
		case idAdd:
			show = home && a.startup.attached == "" && (hasProfiles || a.roles.ready)
		case idHomeManager:
			show = home && a.roles.homeManager()
		case idOpenRelay:
			show = a.page == "roles" && a.roles.ready && rolemaintenance.CanManageRelay(a.roles.Overview)
		case idImport, idManual, idRemove, idPurpose:
			show = a.page == "settings" && a.snapshot.Selected != "" && (id == idPurpose || a.startup.attached == "")
		case idLocalRoles:
			show = a.page == "settings" || home && !hasProfiles
		case idCreateNetwork:
			show = home && !hasProfiles && a.roles.entry().action == homeNew || a.page == "roles" && a.roles.ready && a.roles.hostAction() != ""
		case idRelaySettings:
			show = a.page == "roles" && a.roles.ready && a.roles.canManage()
		case idRolesRefresh:
			show = a.page == "roles"
		case idRemoveHost, idRemoveRelay:
			show = a.page == "roles" && a.roles.ready && a.roles.target(id).CanRemove()
		case idHostAction:
			show = a.page == "share"
		case idHostFile:
			show = a.page == "share" && a.share.offerLocal()
		case idProfiles:
			show = hasProfiles
		case idConnect, idAdvanced:
			show = home && a.snapshot.Selected != ""
		case idStartup:
			show = a.page == "settings" && a.snapshot.Selected != "" && a.startup.attached == ""
		case idPurposeRead, idPurposeHome, idPurposeOffice, idPurposeCancel:
			show = a.page == "purpose" && a.purpose.allows(id)
		case idServices, idOpen, idCopy:
			show = home && len(a.snapshot.Services) > 0
		case idRefresh:
			show = home && active
		case idBack:
			show = !home
		case idCode:
			show = joining && codeErr != nil
		case idClearInvite:
			show = joining && codeErr == nil
		case idSubmit:
			show = joining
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
		if id >= idPurpose && id <= idPurposeCancel || id == idHostAction || id == idHostFile || id == idClearInvite || id == idCode ||
			id >= idLocalRoles && id <= idHomeManager || id == idUpdateAction || id >= idLicenseProject && id <= idLicenseText {
			enabled(h, show && !busy)
		} else {
			enabled(h, !busy)
		}
	}
	canSelect := !busy && !active && a.startup.attached == ""
	enabled(a.controls[idProfiles], canSelect)
	enabled(a.controls[idAdd], canSelect && (hasProfiles || a.roles.ready))
	settings := !busy && !active && a.page == "advanced"
	editable := !busy && !active && a.page == "settings" && a.startup.attached == "" && a.snapshot.Selected != ""
	enabled(a.controls[idImport], editable)
	enabled(a.controls[idManual], editable && !managed)
	enabled(a.controls[idRemove], editable && !managed)
	enabled(a.controls[idAdvanced], home && !busy && a.snapshot.Selected != "")
	enabled(a.controls[idStartup], !busy && a.canConfigureStartup())
	enabled(a.controls[idUpdateAction], !busy && (!a.update.done || a.update.needsReopen() && !active))
	a.renderRoles(busy)
	if a.page == "share" {
		setText(a.controls[idHostAction], a.share.content().button)
		enabled(a.controls[idHostAction], !busy && !a.share.checking)
		enabled(a.controls[idBack], !busy || a.share.canCancel())
		if a.share.canCancel() {
			setText(a.controls[idBack], "取消下载")
		} else {
			setText(a.controls[idBack], "‹ 返回")
		}
	}
	enabled(a.controls[idForwards], settings && !managed)
	enabled(a.controls[idSave], settings && !managed && a.snapshot.Selected != "")
	setText(a.controls[idStartup], a.startupLabel())
	setText(a.controls[idUpdate], a.navUpdateLabel())
	setText(a.controls[idUpdateAction], a.updateLabel())
	// A pending catalog request can always be cancelled by the main button.
	verifying := a.access.pending != nil && !active && !managed
	if managed && a.snapshot.State == desktop.StateRevoked && a.startup.pid != 0 {
		verifying = true
	}
	enabled(a.controls[idConnect], home && !verifying && !a.closing && !a.disconnecting && a.workingText != updatingStartup && (managed || a.snapshot.State != desktop.StateStopping) && (!busy || active && !a.needsAccessCheck()))
	label := connectLabel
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
	if managed {
		label = "打开托盘菜单"
		if a.working && a.workingText == openingTray {
			label = "正在打开…"
		}
	}
	if verifying {
		label = "正在核验…"
	} else if managed && a.snapshot.State == desktop.StateRevoked {
		label = "核验并连接"
	} else if a.needsAccessCheck() {
		label = "重新核验"
	}
	setText(a.controls[idConnect], label)
	if !hasProfiles {
		setText(a.controls[idAdd], "粘贴邀请")
	} else {
		setText(a.controls[idAdd], "＋ 添加连接")
	}
	available := a.snapshot.State == desktop.StateConnected && a.access.pending == nil && !busy && len(a.snapshot.Services) > 0
	enabled(a.controls[idOpen], available)
	enabled(a.controls[idCopy], available)
	enabled(a.controls[idDashboardPreview], false)
	setText(a.controls[idOpen], "打开应用")
	if item, ok := a.selectedService(); ok {
		setText(a.controls[idOpen], "打开「"+item.Name+"」")
		switch item.Kind {
		case "dashboard":
			enabled(a.controls[idOpen], available && item.IsWindow())
			visible(a.controls[idCopy], false)
			enabled(a.controls[idCopy], false)
			label := "快速预览"
			if a.previewing() {
				label = "收起预览"
			}
			setText(a.controls[idDashboardPreview], label)
			visible(a.controls[idDashboardPreview], home)
			enabled(a.controls[idDashboardPreview], home && available && item.IsWindow())
		case "browser":
			enabled(a.controls[idOpen], available && item.IsWindow())
			visible(a.controls[idCopy], false)
			enabled(a.controls[idCopy], false)
		case "http", "https":
			if home && isOrdinaryWeb(item) {
				a.renderWebChoices(available)
			}
		}
	}
	enabled(a.controls[idRefresh], !busy && active)
	enabled(a.controls[idSubmit], !busy && (code == "" || codeErr == nil) && joining)
	setText(a.controls[idSubmit], submitLabel)
	if code == "" {
		setText(a.controls[idSubmit], "粘贴邀请")
	}
	if a.working && joining {
		setText(a.controls[idSubmit], "正在连接…")
	}
	for _, action := range []struct {
		id         int
		text, busy string
	}{
		{idImport, "导入配置", "正在导入…"}, {idSave, "保存设置", "正在保存…"},
		{idRefresh, "刷新", "正在刷新…"}, {idRemove, "移除连接", "正在删除…"},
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
			setText(a.controls[idLaunch], "打开应用")
		}
		enabled(a.controls[idLaunch], available && ready)
	}
	if a.access.pending != nil && a.snapshot.State == desktop.StateConnected {
		setText(a.controls[idLaunch], "正在核验…")
		setText(a.controls[idOpen], "正在核验…")
	}
	a.renderPhone(busy)
	a.renderPublish(busy)
	// Native tab navigation follows child z-order, not painted coordinates.
	order := []int{idNavHome, idShare, idPhonePrivacy, idUpdate, idNavLicenses}
	switch a.page {
	case "purpose":
		order = append(order, idBack, idPurposeRead, idPurposeHome, idPurposeOffice, idPurposeCancel)
	case "publish":
		order = append(order, idBack, idPublishRead, idPublishPurpose, idPublishList, idPublishName, idPublishAction)
	case "update":
		order = append(order, idBack, idUpdateAction)
	case "licenses":
		order = append(order, idBack, idLicenseProject, idLicenseThirdParty, idLicenseText)
	case "add":
		order = append(order, idProfiles, idBack, idCode, idSubmit, idClearInvite)
	case "advanced":
		order = append(order, idBack, idForwards, idSave)
	case "settings":
		order = append(order, idProfiles, idBack, idLocalRoles, idStartup, idPurpose, idManual, idImport, idRemove)
	case "roles":
		order = append(order, idBack, idRolesRefresh, idCreateNetwork, idRemoveHost, idRelaySettings, idOpenRelay, idRemoveRelay)
	case "share":
		order = append(order, idProfiles, idBack, idHostAction, idHostFile)
	case "launch":
		order = append(order, idBack, idKind, idUsername, idAuth, idIdentity, idPickIdentity, idLaunch)
	case "phone":
		order = append(order, idProfiles, idBack, idPhonePickADB, idPhoneDevices, idPhoneRefreshDevices, idPhoneSearch, idPhoneScan, idPhonePackages, idPhoneDetails, idPhoneDisable, idPhoneRestore, idPhoneAudit, idPhoneUninstall)
	case "phone-audit":
		order = append(order, idBack, idPhoneDetails)
	default:
		if home && !hasProfiles {
			order = append(order, idAdd, idCreateNetwork, idHomeManager, idLocalRoles)
		} else {
			order = append(order, idProfiles, idAdd, idConnect, idAdvanced, idHomeManager, idRefresh, idServices, idOpen, idWebPick, idChrome, idEdge, idWebCancel, idCopy, idDashboardPreview)
		}
	}
	previous := uintptr(0)
	for _, id := range order {
		setWindowPos.Call(a.controls[id], previous, 0, 0, 0, 0, 0x13)
		previous = a.controls[id]
	}
	a.layout()
}

func (a *application) work(label string, fn func() error, success func()) {
	a.workResult(label, fn, func(err error) {
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				a.setNotice(err.Error())
			}
		} else if success != nil {
			success()
		}
	})
}

// Deliver the result once on the UI thread. Pages with their own result
// display can handle failures there instead of also showing a footer notice.
func (a *application) workResult(label string, fn func() error, finish func(error)) {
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
			finish(err)
			a.render()
		})
	}()
}

func (a *application) command(id, event int) {
	if a.closing {
		return
	}
	if a.viewer != nil && !a.previewing() && id != idBack && id != 1 && id != 2 {
		a.browserCommand(id, event)
		return
	}
	if (id == idCode || id == idUsername) && event == 0x300 {
		if id == idCode && !a.working {
			a.setNotice("")
		}
		a.render()
		if id == idCode {
			if _, err := claimuri.Parse(strings.TrimSpace(textOf(a.controls[idCode], 16384))); err == nil {
				a.focus(idSubmit)
			}
		}
		return
	}
	if (id == idCode || id == idForwards || id == idUsername || id == idIdentity || id == idPublishName || id == idLicenseText) && (event == 0x100 || event == 0x200) {
		invalidateRect.Call(a.hwnd, 0, 0)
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
	if id >= idPublishList && id <= idPublishPurpose {
		a.publishCommand(id, event)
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
			if name == a.snapshot.Selected {
				a.checkAccess()
				return
			}
			a.work("正在切换连接…", func() error { return a.controller.Select(name) }, a.checkAccess)
		}
		return
	}
	if event != 0 {
		return
	}
	// Recheck ownership before an operation that could duplicate a managed
	// tunnel, change its profile or show a stale confirmation.
	switch id {
	case idConnect, idStartup, idManual, idSave, idRemove, idPurpose, idPurposeRead, idPurposeHome, idPurposeOffice, idPurposeCancel:
		if a.startupChanged() {
			return
		}
	}
	switch id {
	case idNavHome:
		if !a.working && !a.closing {
			a.goHome()
		}
	case idShare:
		a.openShareNav()
	case idUpdate:
		a.openUpdate()
	case idUpdateAction:
		a.updateAction()
	case idNavLicenses, idLicenseProject, idLicenseThirdParty:
		a.showLicense(id)
	case idPurpose, idPurposeRead, idPurposeHome, idPurposeOffice, idPurposeCancel:
		a.purposeAction(id)
	case 2: // Escape/IDCANCEL generated by dialog navigation
		if a.webChoice != nil {
			a.closeWebChoice()
		} else if a.previewing() {
			a.dismissPreview()
			a.render()
		} else if a.page == "share" && a.share.canCancel() {
			a.cancelShare()
		} else if a.page != "home" && !a.working {
			a.navigateBack()
		}
	case 1: // Enter follows the current page's primary action.
		focus, _, _ := getFocus.Call()
		focusID, _, _ := getControlID.Call(focus)
		a.command(a.primaryAction(int(focusID)), 0)
	case idAdd:
		if a.page != "home" || len(a.snapshot.Profiles) == 0 && !a.roles.ready || a.working || a.snapshot.Active != "" || a.startup.attached != "" {
			return
		}
		a.page = "add"
		a.setNotice("")
		a.render()
		a.focus(idCode)
	case idBack:
		if a.page == "share" && a.share.canCancel() {
			a.cancelShare()
		} else {
			a.navigateBack()
		}
	case idHostAction, idHostFile:
		a.openHostAction(id == idHostFile)
	case idLocalRoles, idCreateNetwork, idRolesRefresh, idRelaySettings, idRemoveHost, idRemoveRelay, idOpenRelay, idHomeManager:
		a.roleAction(id)
	case idClearInvite:
		setText(a.controls[idCode], "")
		a.setNotice("")
		a.render()
		a.focus(idCode)
	case idSubmit:
		if a.page != "add" {
			return
		}
		code := strings.TrimSpace(textOf(a.controls[idCode], 16384))
		if code == "" {
			a.focus(idCode)
			sendMessage.Call(a.controls[idCode], 0x302, 0, 0) // WM_PASTE, only on explicit click
			if strings.TrimSpace(textOf(a.controls[idCode], 16384)) == "" {
				a.setNotice("剪贴板里没有邀请，请先复制收到的邀请。")
				a.render()
			}
			return
		}
		if _, err := claimuri.Parse(code); err != nil {
			a.render()
			return
		}
		a.work("正在接受邀请…", func() error { return a.controller.Claim(a.ctx, code) }, func() {
			setText(a.controls[idCode], "")
			a.page = "home"
			a.render()
			a.command(idConnect, 0)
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
			a.setNotice("配置已导入，请在「连接设置」里添加手动转发。")
		})
	case idConnect:
		if a.managed() && a.snapshot.State == desktop.StateRevoked {
			a.retryBackgroundAccess()
			return
		}
		if a.needsAccessCheck() {
			a.setNotice("")
			a.checkAccess()
			return
		}
		if a.managed() {
			a.manageTray()
			return
		}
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
		a.work("正在刷新…", func() error { return a.controller.RefreshServices(a.ctx) }, func() { a.toast("应用列表已刷新") })
	case idRemove:
		if a.working || a.snapshot.Active != "" || a.snapshot.Selected == "" {
			return
		}
		answer, _, _ := messageBox.Call(a.hwnd, uintptr(unsafe.Pointer(utf("确定从这台电脑移除该连接？（服务器上的设备不会被撤销）"))), uintptr(unsafe.Pointer(utf("移除本机连接"))), 0x124)
		if answer == 6 && !a.startupChanged() {
			name := a.snapshot.Selected
			a.work("正在删除…", func() error { return a.controller.Remove(name) }, func() { a.goHome(); a.checkAccess(); a.toast("已移除本机连接") })
		}
	case idStartup:
		a.configureStartup()
	case idAdvanced:
		a.showSettings()
	case idManual:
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
			a.render()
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
	case idWebPick:
		a.pickWebBrowser()
	case idChrome, idEdge:
		a.openInBrowser(id)
	case idWebCancel:
		a.closeWebChoice()
	case idDashboardPreview:
		if a.previewing() {
			a.dismissPreview()
			a.render()
		} else if s, ok := a.selectedService(); ok && a.page == "home" && s.Kind == "dashboard" &&
			a.snapshot.State == desktop.StateConnected && a.confirmService(s) {
			a.openWindowView(s, true)
		}
	case idCopy:
		if s, ok := a.selectedService(); ok && s.LocalAddress != "" && !client.IsWindowKind(s.Kind) && a.snapshot.State == desktop.StateConnected {
			if !a.confirmService(s) {
				return
			}
			if copyText(a.hwnd, s.LocalAddress) != nil {
				a.setNotice("复制失败，请稍后重试")
			} else {
				a.toast(addressCopied)
			}
			a.render()
		}
	case idLaunch:
		a.launch(a.launchService, a.launchKind(), strings.TrimSpace(textOf(a.controls[idUsername], 64)))
	case idPickIdentity:
		selected := a.launchService
		path, err := pickIdentity(a.hwnd)
		if a.closing || a.page != "launch" || a.launchService != selected || !a.customIdentity() || !a.confirmService(selected) {
			return
		}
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
	if a.viewer != nil && !a.previewing() {
		if a.viewer.failed() {
			if focusID == idBack || !a.canRetryBrowser() {
				return idBack
			}
			return idBrowserRetry
		}
		if a.viewer.service.Kind == "dashboard" {
			return idBack
		}
		switch focusID {
		case idBrowserDelete, idBack:
			return focusID
		default:
			return idBrowserInsert
		}
	}
	if focusID == idClearInvite || focusID == idNavLicenses {
		return focusID
	}
	if focusID == idBack && a.page != "home" {
		return idBack
	}
	switch a.page {
	case "publish":
		switch focusID {
		case idPublishRead, idPublishPurpose, idPublishAction:
			return focusID
		case idPublishName:
			return idPublishAction
		case idPublishList:
			if a.publish.primary() {
				return idPublishAction
			}
		}
		return 0
	case "purpose":
		switch focusID {
		case idPurposeHome, idPurposeOffice, idPurposeCancel:
			return focusID
		}
		return idPurposeRead
	case "update":
		return idUpdateAction
	case "licenses":
		switch focusID {
		case idNavHome, idShare, idPhonePrivacy, idUpdate, idLicenseProject, idLicenseThirdParty:
			return focusID
		}
		return 0
	case "add":
		return idSubmit
	case "share":
		if focusID == idHostFile {
			return idHostFile
		}
		return idHostAction
	case "settings":
		switch focusID {
		case idImport, idRemove, idPurpose, idManual, idLocalRoles:
			return focusID
		}
		return 0
	case "roles":
		switch focusID {
		case idCreateNetwork, idRelaySettings, idOpenRelay, idRemoveHost, idRemoveRelay:
			return focusID
		}
		return idRolesRefresh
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
		case idNavHome, idShare, idPhonePrivacy, idUpdate, idAdd, idAdvanced, idStartup, idLocalRoles, idCreateNetwork, idHomeManager, idCopy, idDashboardPreview, idWebPick, idChrome, idEdge, idWebCancel, idRefresh:
			return focusID
		}
		if a.snapshot.Selected == "" {
			if !a.roles.ready {
				return 0
			}
			if a.roles.homeManager() {
				return idHomeManager
			}
			return idAdd
		}
		return idConnect
	}
}

func (a *application) goHome() {
	if a.working {
		return
	}
	a.closeBrowser()
	setText(a.controls[idCode], "")
	setText(a.controls[idUsername], "")
	a.clearIdentity()
	sendMessage.Call(a.controls[idAuth], 0x14e, 0, 0)
	a.launchService = desktop.Service{}
	a.purpose = purposeView{}
	a.fromPublish = false
	a.page = "home"
	a.setNotice("")
	a.render()
}
func (a *application) inviteFeedback(fallback string) (string, uintptr) {
	code := strings.TrimSpace(textOf(a.controls[idCode], 16384))
	if code == "" {
		return fallback, a.kumo.textSubtle
	}
	if info, err := claimuri.Parse(code); err == nil {
		return "核对邀请地址 · " + info.Host(), a.kumo.textSuccess
	}
	return "邀请不完整，请重新复制邀请", a.kumo.textWarning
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
	if a.snapshot.State != desktop.StateConnected || a.access.pending != nil || a.working || a.snapshot.Busy || a.disconnecting {
		return
	}
	a.webChoice = nil
	s, ok := a.selectedService()
	if !ok {
		return
	}
	if client.IsWindowKind(s.Kind) {
		a.openBrowser(s)
		return
	}
	if s.Kind == "udp" {
		a.command(idCopy, 0)
		return
	}
	if s.Kind == "ssh" || s.Kind == "tcp" {
		if !a.confirmService(s) {
			return
		}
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
	if !slices.Contains(a.snapshot.Services, s) {
		a.goHome()
		a.setNotice("应用已更新，请重新选择")
		a.render()
		return
	}
	if !a.confirmService(s) {
		return
	}
	identity := ""
	if kind == "ssh" && a.customIdentity() {
		identity = a.identityFile
	}
	if err := openNative(a.hwnd, s, kind, username, identity); err != nil {
		a.setNotice(err.Error())
	} else {
		switch kind {
		case "http", "https":
			a.toast("已交给默认浏览器打开")
		case "ssh":
			a.toast("已打开 SSH 终端，请在终端中完成登录")
		default:
			a.toast("已交给系统客户端打开")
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
	if a.previewing() {
		a.paintPreview(dc)
	} else if a.viewer != nil {
		a.paintBrowser(dc)
		return
	}
	var r rect
	getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&r)))
	fillRect.Call(dc, uintptr(unsafe.Pointer(&r)), a.kumo.canvas)
	side := rect{0, 0, a.s(224), r.bottom}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&side)), a.kumo.elevated)
	line := rect{a.s(223), 0, a.s(224), r.bottom}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&line)), a.kumo.hairline)
	ink, muted := a.kumo.textStrong, a.kumo.textSubtle
	write := func(text string, x, y, w, h int32, font, c uintptr) {
		paintText(dc, text, rect{a.s(x), a.s(y), a.s(x + w), a.s(y + h)}, font, c, 0x10|0x8000)
	}
	paintEditFrame := func(fx, fy, fw, fh int32, controlID int) {
		frame := rect{a.s(fx), a.s(fy), a.s(fx + fw), a.s(fy + fh)}
		focus, _, _ := getFocus.Call()
		ring := a.kumo.line
		if focus == a.controls[controlID] {
			ring = a.kumo.focusRing
		}
		ringedBox(dc, frame, ring, a.kumo.control, a.s(8))
		if controlID == idCode {
			if _, err := claimuri.Parse(strings.TrimSpace(textOf(a.controls[idCode], 16384))); err == nil {
				write("邀请已识别", fx+14, fy+(fh-24)/2, fw-128, 24, a.strongFont, a.kumo.textSuccess)
			}
		}
	}
	mark := rect{a.s(22), a.s(24), a.s(66), a.s(68)}
	a.paintWolfMark(dc, mark)
	write("懒狼", 78, 26, 130, 26, a.brandFont, ink)
	write(desktopVersionLabel(), 78, 52, 130, 18, a.smallFont, muted)
	sepY := a.sidebarGeometry().sepY
	sep := rect{a.s(16), a.s(sepY), a.s(208), a.s(sepY + 1)}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&sep)), a.kumo.hairline)
	x, w := int32(260), a.width-296
	switch a.page {
	case "phone", "phone-audit":
		a.paintPhone(dc)
	case "publish":
		a.paintPublish(dc, x, w, paintEditFrame)
	case "purpose":
		title, detail, hint := a.purpose.lines()
		if a.working {
			title, detail, hint = a.workingText, "", ""
		}
		write("连接用途", x, 66, w, 34, a.titleFont, ink)
		write("用途决定这台电脑能打开哪些应用、是否分享本机应用。", x, 104, w, 22, a.smallFont, muted)
		write(title, x, 142, w, 28, a.strongFont, ink)
		write(detail, x, 176, w, 26, a.font, muted)
		write(hint, x, 206, w, 42, a.smallFont, muted)
	case "licenses":
		write("开源许可", x, 66, w, 34, a.titleFont, ink)
		paintEditFrame(x, 164, w, a.height-198, idLicenseText)
		return
	case "update":
		write("检查更新", x, 66, w, 34, a.titleFont, ink)
		write(desktopAttribution, x, 104, w, 22, a.smallFont, muted)
		headline := ink
		if a.update.failure != "" {
			headline = a.kumo.textWarning
		}
		write(a.updateHeadline(), x, 134, w, 27, a.strongFont, headline)
		write(a.updateDetail(), x, 165, w, 40, a.smallFont, muted)
		if a.working && a.update.downloading {
			track, fill := a.updateBar()
			rounded(dc, track, a.kumo.recessed, a.s(4))
			if fill.right > fill.left {
				rounded(dc, fill, a.kumo.brand, min(a.s(4), (fill.right-fill.left)/2))
			}
		}
	case "home":
		f := a.homeLayout()
		if len(a.snapshot.Profiles) == 0 {
			a.paintWelcome(dc, x, w, f)
		} else if a.snapshot.Selected != "" {
			a.paintLayerCard(dc, x-16, f.cardTop, w+32, f.cardHeight, 0, "")
			titleWidth := w
			if a.roles.homeManager() {
				titleWidth -= 150
			}
			paintText(dc, displayProfile(a.snapshot.Selected), rect{a.s(x), a.s(f.title), a.s(x + titleWidth), a.s(f.title + 40)}, a.titleFont, ink, 0x20|0x8000)
			dotBrush := a.kumo.dotNeutral
			switch a.snapshot.State {
			case desktop.StateConnected:
				dotBrush = a.kumo.dotSuccess
			case desktop.StateConnecting, desktop.StateReconnecting, desktop.StateStopping, checkingAccess, unknownAccess:
				dotBrush = a.kumo.dotWarning
			case desktop.StateError, desktop.StateOffline, desktop.StateRevoked:
				dotBrush = a.kumo.dotDanger
			}
			a.paintKumoBadgeDot(dc, x, f.badge, 148, stateText(a.snapshot.State), dotBrush)
			if a.managed() && a.snapshot.State == desktop.StateConnected {
				write("后台运行中 · 可在任务栏右下角的懒狼图标里查看或断开", x+164, f.badge+2, w-170, 24, a.smallFont, muted)
			} else if a.managed() && a.snapshot.State == desktop.StateIdle {
				write("连接时会核验设备授权", x+164, f.badge+2, w-170, 24, a.smallFont, muted)
			}
			heading := "可用应用"
			if len(a.snapshot.Services) > 0 {
				heading += "  ·  " + strconv.Itoa(len(a.snapshot.Services))
			} else if a.roles.homeManager() && (a.snapshot.State == desktop.StateIdle || a.snapshot.State == desktop.StateOffline || a.snapshot.State == desktop.StateError) {
				heading = "这台电脑"
			}
			write(heading, x, f.heading, w-110, 27, a.strongFont, ink)
			if len(a.snapshot.Services) == 0 {
				emptyWell := rect{a.s(x), a.s(f.list), a.s(x + w), a.s(f.list + f.listHeight)}
				ringedBox(dc, emptyWell, a.kumo.hairline, a.kumo.recessed, a.s(8))
				empty, detail := "连接后即可查看应用", ""
				switch a.snapshot.State {
				case desktop.StateRevoked, checkingAccess, unknownAccess:
					empty, detail = a.accessHint()
				case desktop.StateConnected:
					empty, detail = "还没有可用的应用", "请让管理员在「我的设备」中为这台电脑分配应用。"
					if a.startup.needsUpdate {
						empty, detail = "开机连接需要更新", "请更新懒狼后台服务，再查看已授权的应用。"
					}
				case desktop.StateConnecting, desktop.StateReconnecting:
					empty, detail = "正在连接并同步应用列表…", ""
				case desktop.StateIdle, desktop.StateOffline, desktop.StateError:
					if a.roles.homeManager() {
						entry := a.roles.entry()
						empty, detail = entry.title, entry.detail
					}
				}
				if f.listHeight < 84 {
					write(empty, x+20, f.list+6, w-40, 22, a.strongFont, ink)
					write(detail, x+20, f.list+29, w-40, 22, a.smallFont, muted)
				} else {
					write(empty, x+24, f.list+min(32, max(10, (f.listHeight-58)/2)), w-48, 26, a.strongFont, ink)
					write(detail, x+24, f.list+min(68, f.listHeight-40), w-48, 34, a.smallFont, muted)
				}
			}
		}
	case "settings":
		a.paintSettings(dc, x, w)
	case "share":
		a.paintShare(dc, x, w)
	case "roles":
		a.paintRoles(dc, x, w)
	case "add":
		titleY, labelY, editY, editH, hintY := int32(72), int32(128), int32(166), int32(48), int32(222)
		if a.height < 590 {
			titleY, labelY, editY, editH, hintY = 44, 100, 138, 44, 190
		}
		write("连接另一台电脑", x, titleY, w, 40, a.titleFont, ink)
		write(invitePasteHint, x, labelY, w, 24, a.font, muted)
		paintEditFrame(x, editY, w, editH, idCode)
		hint, hintColor := a.inviteFeedback("粘贴后点「连接」，就能打开那台电脑分享的应用。")
		write(hint, x, hintY, w, 26, a.smallFont, hintColor)
	case "advanced":
		write("手动转发", x, 72, w, 36, a.titleFont, ink)
		write("每行一条，例如 13389=10.66.67.2:3389", x, 114, w, 24, a.smallFont, muted)
		paintEditFrame(x, 148, w, a.height-264, idForwards)
	case "launch":
		f := a.launchLayout()
		title := "打开应用"
		if a.launchKind() == "ssh" {
			title = "连接终端"
		}
		write(title, x, f.title, w, 44, a.titleFont, ink)
		write(a.launchService.Name, x, f.service, w, 28, a.font, muted)
		if a.launchKind() == "ssh" {
			write("用户名", x, f.userLabel, w, 26, a.strongFont, ink)
			paintEditFrame(x, f.user, w, 34, idUsername)
			write("认证方式", x, f.authLabel, w, 26, a.strongFont, ink)
			if a.customIdentity() {
				paintEditFrame(x, f.identity, max(80, w-124), 34, idIdentity)
			}
			write("密钥口令和登录提示会在终端中显示。", x, f.hint, w, 26, a.smallFont, muted)
		}
	}
	message := a.notice
	if message == "" && !a.managed() && a.page != "phone" && a.page != "phone-audit" && a.page != "update" && a.page != "purpose" && a.page != "share" && a.page != "publish" && a.page != "roles" {
		message = a.snapshot.Message
	}
	if a.working && message == "" && a.page != "update" && a.page != "purpose" && a.page != "share" {
		message = a.workingText
	}
	if message == "" && a.page == "launch" && a.launchKind() == "ssh" {
		if !sshUser.MatchString(strings.TrimSpace(textOf(a.controls[idUsername], 64))) {
			message = "填写用户名后继续。"
		} else if a.customIdentity() && a.identityFile == "" {
			message = "选择要使用的私钥文件后继续。"
		}
	}
	if message != "" {
		msgColor := muted
		if a.notice != "" && !a.working && !a.closing {
			msgColor = a.kumo.textWarning
		}
		write(message, x, a.height-38, w, 30, a.smallFont, msgColor)
	}
}

func isConnectPage(page string) bool {
	switch page {
	case "home", "add", "settings", "advanced", "purpose", "launch", "roles":
		return true
	}
	return false
}

func (a *application) purposePrimary() int {
	if a.page != "purpose" {
		return 0
	}
	if a.purpose.allows(idPurposeHome) {
		return idPurposeHome
	}
	if a.purpose.allows(idPurposeOffice) {
		return idPurposeOffice
	}
	return 0
}

func (a *application) phonePrimary() int {
	if a.page != "phone" || a.working || a.closing {
		return 0
	}
	if a.phone.serial != "" && a.phone.scan == nil && a.phone.client != nil {
		return idPhoneScan
	}
	if a.phone.scan != nil && a.phone.scan.Serial == a.phone.serial {
		if p, ok := a.phoneSelected(); ok {
			if p.CanDisable {
				return idPhoneDisable
			}
			if p.CanRestore || p.NeedsRecoveryReview {
				return idPhoneRestore
			}
		}
	}
	return 0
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
	case desktop.StateRevoked:
		return "设备授权无效"
	case checkingAccess:
		return "正在核验…"
	case unknownAccess:
		return "授权待确认"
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

// A profile lock alone cannot tell us whether a remote connection succeeded.
func (a *application) profileSubtitle(p desktop.ProfileSummary) (string, uintptr) {
	switch {
	case p.Name == a.snapshot.Selected && a.snapshot.State == desktop.StateRevoked:
		return stateText(a.snapshot.State), a.kumo.textDanger
	case p.Name == a.snapshot.Selected && (a.snapshot.State == checkingAccess || a.snapshot.State == unknownAccess):
		return stateText(a.snapshot.State), a.kumo.textSubtle
	case p.Name == a.startup.name && p.Name != a.snapshot.Active:
		if a.managed() && a.snapshot.State == desktop.StateConnected {
			return "已连接 · 后台运行", a.kumo.textSuccess
		}
		return "开机连接", a.kumo.textSubtle
	case p.Invalid:
		return "连接记录不可用", a.kumo.textDanger
	case p.Name == a.snapshot.Active:
		color := a.kumo.textSubtle
		if a.snapshot.State == desktop.StateConnected {
			color = a.kumo.textSuccess
		}
		return stateText(a.snapshot.State), color
	case p.InUse:
		return "使用中", a.kumo.textSubtle
	default:
		return "待连接", a.kumo.textSubtle
	}
}

func (a *application) draw(d *drawItem) {
	if d.controlType == 3 {
		a.drawComboItem(d)
		return
	}
	box := d.bounds
	ink := a.kumo.textStrong
	muted := a.kumo.textSubtle
	id := int(d.controlID)
	nav := id == idNavHome || id == idShare || id == idPhonePrivacy || id == idUpdate || id == idNavLicenses
	background := a.kumo.canvas
	welcome := a.page == "home" && len(a.snapshot.Profiles) == 0
	switch {
	case nav || id == idProfiles || id == idAdd && !welcome:
		background = a.kumo.elevated
	case welcome && (id == idAdd || id == idHomeManager || id == idCreateNetwork || id == idLocalRoles):
		background = a.kumo.base
	case id == idConnect || id == idAdvanced || id == idStartup:
		background = a.kumo.base
	}
	fillRect.Call(d.dc, uintptr(unsafe.Pointer(&box)), background)
	if d.controlType == 4 { // ODT_BUTTON
		navActive := (id == idNavHome && isConnectPage(a.page)) || (id == idShare && (a.page == "share" || a.page == "publish")) ||
			(id == idPhonePrivacy && strings.HasPrefix(a.page, "phone")) || (id == idUpdate && a.page == "update") ||
			(id == idNavLicenses && a.page == "licenses")
		primary := false
		switch {
		case welcome:
			primary = id == idAdd && !a.roles.homeManager() || id == idHomeManager
		case a.page == "home":
			primary = id == idOpen && a.snapshot.State == desktop.StateConnected || id == idConnect && a.snapshot.State != desktop.StateConnected
		case a.page == "add":
			primary = id == idSubmit
		case a.page == "share":
			primary = id == idHostAction
		case a.page == "update":
			primary = id == idUpdateAction
		case a.page == "licenses":
			primary = id == a.licenseTab
		case a.page == "launch":
			primary = id == idLaunch
		case a.page == "advanced":
			primary = id == idSave
		case a.page == "publish":
			primary = id == idPublishAction && a.publish.primary()
		case a.page == "roles":
			primary = id == idCreateNetwork
		case a.page == "purpose":
			primary = id == a.purposePrimary()
		case a.page == "phone":
			primary = id == a.phonePrimary()
		}
		if id == idBrowserInsert || id == idBrowserRetry {
			primary = true
		}
		if id == idOpen && a.webChoice != nil {
			primary = false
		}
		variant := kumoBtnSecondary
		if nav {
			if navActive {
				variant = kumoBtnNavActive
			} else {
				variant = kumoBtnNav
			}
		} else if primary {
			variant = kumoBtnPrimary
		} else if id == idRemove || id == idPhoneUninstall || id == idRemoveHost || id == idRemoveRelay {
			variant = kumoBtnSecondaryDestructive
		}
		if id == idStartup && a.workingText != updatingStartup {
			a.paintStartupSwitch(d, box)
			return
		}
		a.paintKumoButton(d.dc, box, textOf(d.hwnd, 100), variant, d.state&1 != 0, d.state&4 != 0, d.state&0x10 != 0)
		return
	}
	if d.controlType != 2 || d.itemID == 0xffffffff {
		return
	}
	if id == idPhonePackages {
		a.drawPhonePackage(d)
		return
	}
	if id == idPublishList {
		a.drawPublishItem(d)
		return
	}
	selected := d.state&1 != 0
	box.left += a.s(2)
	box.top += a.s(3)
	box.right -= a.s(2)
	box.bottom -= a.s(3)
	if selected {
		ringedBox(d.dc, box, a.kumo.brand, a.kumo.brandTint, a.s(10))
		accent := rect{box.left + a.s(4), box.top + a.s(12), box.left + a.s(7), box.bottom - a.s(12)}
		rounded(d.dc, accent, a.kumo.brand, a.s(3))
	} else if id == idServices {
		ringedBox(d.dc, box, a.kumo.line, a.kumo.base, a.s(10))
	}
	box.left += a.s(14)
	box.right -= a.s(12)
	if d.controlID == idProfiles && int(d.itemID) < len(a.snapshot.Profiles) {
		p := a.snapshot.Profiles[d.itemID]
		title := displayProfile(p.Name)
		sub, subColor := a.profileSubtitle(p)
		top := box
		top.top += max(a.s(2), (box.bottom-box.top-a.s(42))/2)
		titleHeight := min(a.s(21), (box.bottom-top.top)/2)
		top.bottom = top.top + titleHeight
		paintText(d.dc, title, top, a.strongFont, ink, 0x20|0x8000)
		top.top += titleHeight + a.s(2)
		top.bottom = box.bottom - a.s(2)
		paintText(d.dc, sub, top, a.smallFont, subColor, 0x20|0x8000)
	} else if d.controlID == idServices && int(d.itemID) < len(a.snapshot.Services) {
		s := a.snapshot.Services[d.itemID]
		iconSize := min(a.s(44), box.bottom-box.top-a.s(12))
		iconTop := box.top + (box.bottom-box.top-iconSize)/2
		icon := rect{box.left, iconTop, box.left + iconSize, iconTop + iconSize}
		iconBg := a.kumo.recessed
		iconInk := a.kumo.textDefault
		if selected {
			iconBg = a.kumo.base
			iconInk = a.kumo.textLink
		}
		ringedBox(d.dc, icon, a.kumo.hairline, iconBg, a.s(10))
		a.paintServiceGlyph(d.dc, icon, s.Kind, iconInk)
		box.left += a.s(56)
		top := box
		top.top += max(a.s(1), (box.bottom-box.top-a.s(50))/2)
		titleHeight := min(a.s(24), (box.bottom-top.top)/2)
		top.bottom = top.top + titleHeight
		paintText(d.dc, s.Name, top, a.strongFont, ink, 0x20|0x8000)
		top.top += titleHeight + a.s(3)
		top.bottom = box.bottom
		subText := serviceHint(s, a.snapshot.Services)
		paintText(d.dc, subText, top, a.smallFont, muted, 0x20|0x8000)
	}
	if d.state&0x10 != 0 {
		drawFocusRect.Call(d.dc, uintptr(unsafe.Pointer(&d.bounds)))
	}
}

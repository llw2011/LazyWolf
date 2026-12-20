//go:build windows

package clienttray

import (
	"errors"
	"runtime"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"

	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
)

const (
	className = "LazyWolfClientTrayWindow"
	mutexName = `Local\LazyWolf.ClientTray`

	wmClose           = 0x10
	wmDestroy         = 0x02
	wmQueryEndSession = 0x11
	wmEndSession      = 0x16
	wmActivateApp     = 0x1c
	wmContextMenu     = 0x7b
	wmIcon            = 0x8001
	wmCompleted       = 0x8002
	wmProbe           = 0x8003
	wmShowMenu        = 0x8004
	wmCloseTray       = 0x8005
	wmDisplayMenu     = 0x8006
	wmStatusChanged   = 0x8007

	iconID        = 1
	nimAdd        = 0
	nimModify     = 1
	nimDelete     = 2
	nimSetFocus   = 3
	nimSetVersion = 4
)

var (
	user            = windows.NewLazySystemDLL("user32.dll")
	registerClass   = user.NewProc("RegisterClassExW")
	unregisterClass = user.NewProc("UnregisterClassW")
	createWindow    = user.NewProc("CreateWindowExW")
	destroyWindow   = user.NewProc("DestroyWindow")
	defWindowProc   = user.NewProc("DefWindowProcW")
	findWindow      = user.NewProc("FindWindowW")
	getMessage      = user.NewProc("GetMessageW")
	dispatchMessage = user.NewProc("DispatchMessageW")
	postMessage     = user.NewProc("PostMessageW")
	postQuit        = user.NewProc("PostQuitMessage")
	sendTimeout     = user.NewProc("SendMessageTimeoutW")
	registerMessage = user.NewProc("RegisterWindowMessageW")
	loadImage       = user.NewProc("LoadImageW")
	loadIcon        = user.NewProc("LoadIconW")
	getCursorPos    = user.NewProc("GetCursorPos")
	createPopupMenu = user.NewProc("CreatePopupMenu")
	appendMenu      = user.NewProc("AppendMenuW")
	destroyMenu     = user.NewProc("DestroyMenu")
	trackMenu       = user.NewProc("TrackPopupMenu")
	setForeground   = user.NewProc("SetForegroundWindow")
	allowForeground = user.NewProc("AllowSetForegroundWindow")
	endMenu         = user.NewProc("EndMenu")
	setTimer        = user.NewProc("SetTimer")
	killTimer       = user.NewProc("KillTimer")
	doubleClickTime = user.NewProc("GetDoubleClickTime")
	messageBox      = user.NewProc("MessageBoxW")
	notify          = windows.NewLazySystemDLL("shell32.dll").NewProc("Shell_NotifyIconW")

	current  atomic.Pointer[tray]
	callback = windows.NewCallback(windowProc)
)

type point struct{ x, y int32 }

// Keep the source with the anchor across an asynchronous status read. The
// Win32 POINT used by GetCursorPos and MSG must remain exactly two LONGs.
type menuRequest struct {
	point
	keyboard bool
}

func keyboardActivation(version4 bool, w, l uintptr) bool {
	return version4 && (uint16(l) == 0x401 || (uint16(l) == wmContextMenu && uint32(w) == 0xffffffff))
}

func (req menuRequest) returnFocus(selected action, foreground bool) bool {
	return req.keyboard && foreground && selected != exitTray && selected != openDesktop && !selected.isShortcut()
}

type message struct {
	hwnd           uintptr
	id             uint32
	wparam, lparam uintptr
	time           uint32
	pt             point
	private        uint32
}

type windowClass struct {
	size, style                        uint32
	proc                               uintptr
	classExtra, windowExtra            int32
	instance, icon, cursor, background uintptr
	menu, name                         *uint16
	smallIcon                          uintptr
}

// NOTIFYICONDATAW, including the Vista+ trailing GUID and balloon icon.
type iconData struct {
	size                uint32
	hwnd                uintptr
	id, flags, callback uint32
	icon                uintptr
	tip                 [128]uint16
	state, stateMask    uint32
	info                [256]uint16
	version             uint32
	infoTitle           [64]uint16
	infoFlags           uint32
	guid                windows.GUID
	balloonIcon         uintptr
}

func wide(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

type tray struct {
	hwnd, icon, taskbarCreated      uintptr
	added, version4, popup, exiting bool
	state                           snapshot
	pending                         *menuRequest
	click                           iconClick
	working                         action
	stale, watching, tracking       bool
	commands                        service
	completed                       chan result
}

// Running checks whether this session's hidden owner reports an installed
// notification icon. No service command, dialog or user data is involved.
func Running() bool { return request(wmProbe) }

// ShowInstalledMenu is invoked by the foreground desktop on an explicit
// click. Only hand off focus to the installed tray, never to an arbitrary
// process with the same window class. Keep its PID pinned through delivery.
func ShowInstalledMenu() (found, opened bool) {
	return requestInstalled(wmShowMenu)
}

// CloseForUpdate waits for the icon owner to release its per-session mutex.
// It never terminates a process or targets a tray in another user's session.
func CloseForUpdate() (found, closed bool) {
	return requestInstalled(wmCloseTray)
}

func requestInstalled(msg uintptr) (bool, bool) {
	h, _, _ := findWindow.Call(uintptr(unsafe.Pointer(wide(className))), 0)
	if h == 0 {
		return false, false
	}
	var pid uint32
	window := windows.HWND(h)
	if tid, _ := windows.GetWindowThreadProcessId(window, &pid); tid == 0 || !validTrayPID(pid) {
		return true, false
	}
	rights := uint32(windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if msg == wmCloseTray {
		rights |= windows.SYNCHRONIZE
	}
	process, err := windows.OpenProcess(rights, false, pid)
	if err != nil {
		return true, false
	}
	defer windows.CloseHandle(process)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(process, 0, &buf[0], &n) != nil ||
		!clientsvc.IsInstalledImage(windows.UTF16ToString(buf[:n])) {
		return true, false
	}
	var owner uint32
	if tid, _ := windows.GetWindowThreadProcessId(window, &owner); tid == 0 || owner != pid {
		return true, false
	}
	if msg == wmCloseTray {
		if !requestWindow(h, wmCloseTray) {
			return true, false
		}
		result, err := windows.WaitForSingleObject(process, 5000)
		return true, err == nil && result == windows.WAIT_OBJECT_0
	}
	if ok, _, _ := allowForeground.Call(uintptr(pid)); ok == 0 {
		return true, false
	}
	return true, requestWindow(h, wmShowMenu)
}

func validTrayPID(pid uint32) bool { return pid != 0 && pid != ^uint32(0) }

// Close requests tray exit only. A missing tray is already closed. Success
// means the request was accepted, not that the process has terminated.
func Close() bool { return request(wmCloseTray) }

func request(msg uintptr) bool {
	h, _, _ := findWindow.Call(uintptr(unsafe.Pointer(wide(className))), 0)
	if h == 0 {
		return msg == wmCloseTray
	}
	return requestWindow(h, msg)
}

func requestWindow(h, msg uintptr) bool {
	var reply uintptr
	ok, _, _ := sendTimeout.Call(h, msg, 0, 0, 0x2, 500, uintptr(unsafe.Pointer(&reply)))
	return ok != 0 && reply == 1
}

// Run hosts the tray on one GUI thread. The Local mutex is scoped to the
// interactive session, independent of the service in session zero.
func Run(launch func(desktop.Service) error) error { return run(false, launch) }

// RunWithMenu is the explicit desktop-managed launch. Ordinary logon via
// Run stays silent, even when another instance owns the icon.
func RunWithMenu(launch func(desktop.Service) error) error { return run(true, launch) }

func run(initialMenu bool, launch func(desktop.Service) error) error {
	mutex, err := windows.CreateMutex(nil, false, wide(mutexName))
	if mutex != 0 {
		defer windows.CloseHandle(mutex)
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if initialMenu {
			if _, opened := ShowInstalledMenu(); !opened {
				return errors.New("暂时无法打开懒狼托盘菜单")
			}
		}
		return nil
	}
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var module windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &module); err != nil {
		return err
	}
	t := &tray{
		state: snapshot{label: "正在获取状态…"},
		commands: service{query: clientsvc.Query, statusText: clientsvc.StatusText,
			start: clientsvc.Start, stop: clientsvc.Stop, restart: clientsvc.Restart,
			current: clientsvc.CurrentDesktop, openMain: openMainWindow, launch: launch},
		completed: make(chan result, 1),
	}
	t.taskbarCreated, _, _ = registerMessage.Call(uintptr(unsafe.Pointer(wide("TaskbarCreated"))))
	// Shared handles use the desktop executable's embedded group icon, id 1.
	t.icon, _, _ = loadImage.Call(uintptr(module), 1, 1, 16, 16, 0x8000)
	if t.icon == 0 {
		t.icon, _, _ = loadIcon.Call(0, 32512)
	}
	if t.taskbarCreated == 0 || t.icon == 0 {
		return errors.New("无法初始化懒狼托盘")
	}
	class := windowClass{proc: callback, instance: uintptr(module), name: wide(className)}
	class.size = uint32(unsafe.Sizeof(class))
	atom, _, err := registerClass.Call(uintptr(unsafe.Pointer(&class)))
	if atom == 0 {
		return err
	}
	defer unregisterClass.Call(atom, class.instance)
	// A hidden top-level tool window receives session and Explorer broadcasts.
	// A message-only window would miss TaskbarCreated.
	t.hwnd, _, err = createWindow.Call(0x80, uintptr(unsafe.Pointer(class.name)), 0, 0x80000000,
		0, 0, 0, 0, 0, 0, class.instance, 0)
	if t.hwnd == 0 {
		return err
	}
	defer func() {
		if t.hwnd != 0 {
			destroyWindow.Call(t.hwnd)
		}
	}()
	current.Store(t)
	defer current.Store(nil)
	defer t.removeIcon()
	// A running service may not have completed a handshake yet. Arm the
	// subscriptions before our first snapshot. Only the UI thread owns t.
	hwnd := t.hwnd
	if stop, err := clientsvc.WatchStatus(func() {
		postMessage.Call(hwnd, wmStatusChanged, 0, 0)
	}); err == nil {
		t.watching = true
		defer stop()
	}
	if !t.addIcon() {
		// At sign-in we may precede Explorer. Its broadcast will add the
		// icon once the taskbar exists, without retry timers.
		if shell, _, _ := findWindow.Call(uintptr(unsafe.Pointer(wide("Shell_TrayWnd"))), 0); shell != 0 {
			return errors.New("无法显示懒狼托盘图标")
		}
	}
	if initialMenu {
		t.openMenu(menuRequest{point: cursorPosition()})
	} else {
		t.begin(refresh)
	}
	var msg message
	for {
		ok, _, err := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		switch int32(ok) {
		case -1:
			return err
		case 0:
			return nil
		}
		dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func (t *tray) shell(op uintptr) bool {
	d := iconData{hwnd: t.hwnd, id: iconID}
	d.size = uint32(unsafe.Sizeof(d))
	switch op {
	case nimAdd, nimModify:
		const nifMessageIconTipShowTip = 1 | 2 | 4 | 0x80
		d.flags, d.callback, d.icon = nifMessageIconTipShowTip, wmIcon, t.icon
		tip, _ := windows.UTF16FromString("懒狼 · " + t.tip())
		copy(d.tip[:len(d.tip)-1], tip)
	case nimSetVersion:
		d.version = 4
	}
	ok, _, _ := notify.Call(op, uintptr(unsafe.Pointer(&d)))
	return ok != 0
}

func (t *tray) addIcon() bool {
	t.added = t.shell(nimAdd) || t.shell(nimModify)
	t.version4 = t.added && t.shell(nimSetVersion)
	return t.added
}

func (t *tray) removeIcon() {
	if t.added {
		t.shell(nimDelete)
		t.added = false
	}
}

func windowProc(hwnd, msg, w, l uintptr) uintptr {
	t := current.Load()
	if t != nil && hwnd == t.hwnd {
		switch msg {
		case wmProbe, wmShowMenu, wmCloseTray:
			if t.acceptRequest(msg, w, l, func(id uintptr) bool {
				ok, _, _ := postMessage.Call(hwnd, id, 0, 0)
				return ok != 0
			}) {
				return 1
			}
			return 0
		case wmDisplayMenu:
			t.cancelClick()
			t.openMenu(menuRequest{point: cursorPosition()})
			return 0
		case wmActivateApp:
			if w == 0 && t.deactivate() {
				endMenu.Call()
			}
		case t.taskbarCreated:
			t.cancelClick()
			if !t.exiting {
				t.addIcon()
				t.statusChanged()
			}
			return 0
		case wmStatusChanged:
			t.statusChanged()
			return 0
		case wmIcon:
			if !t.popup && !t.exiting {
				t.iconEvent(w, l)
			}
			return 0
		case 0x113: // WM_TIMER: one delayed left-click, never a status poll.
			if t.click.armed && w == t.click.id {
				pos := t.click.menu
				t.cancelClick()
				t.openMenu(pos)
			}
			return 0
		case wmCompleted:
			t.finish()
			return 0
		case wmQueryEndSession:
			return 1
		case wmEndSession:
			if w != 0 {
				destroyWindow.Call(hwnd)
			}
			return 0
		case wmClose:
			t.quit()
			return 0
		case wmDestroy:
			t.cancelClick()
			t.exiting = true
			t.removeIcon()
			t.hwnd = 0
			postQuit.Call(0)
			return 0
		}
	}
	r, _, _ := defWindowProc.Call(hwnd, msg, w, l)
	return r
}

// Only shell UI requests cross process boundaries. Queue the actual UI
// work so a modal menu cannot hold the desktop caller in SendMessage.
func (t *tray) acceptRequest(msg, w, l uintptr, enqueue func(uintptr) bool) bool {
	if w != 0 || l != 0 {
		return false
	}
	switch msg {
	case wmProbe:
		return t.added && !t.exiting
	case wmShowMenu:
		return !t.exiting && !t.popup && enqueue(wmDisplayMenu)
	case wmCloseTray:
		return t.exiting || enqueue(wmClose)
	}
	return false
}

func cursorPosition() point {
	var pos point
	getCursorPos.Call(uintptr(unsafe.Pointer(&pos)))
	return pos
}

func (t *tray) deactivate() bool {
	t.pending = nil
	return t.tracking
}

func (t *tray) openMenu(pos menuRequest) {
	if t.popup || t.exiting {
		return
	}
	// Claim focus while the user action is current. If they switch away
	// during the asynchronous status read, do not steal it back later.
	if t.hwnd != 0 {
		setForeground.Call(t.hwnd)
	}
	if t.working == 0 || t.working == refresh {
		t.pending = &pos
		t.begin(refresh)
	} else {
		t.showMenu(pos)
	}
}

func activated(version4 bool, w, l uintptr) bool {
	if version4 {
		event := uint16(l)
		return uint16(l>>16) == iconID && (event == 0x400 || event == 0x401 || event == wmContextMenu)
	}
	return w == iconID && (l == 0x202 || l == 0x205) // legacy left/right button up
}

type iconClick struct {
	id     uintptr
	menu   menuRequest
	armed  bool
	skipUp bool
}

type clickAction int

const (
	ignoreClick clickAction = iota
	delayMenu
	immediateMenu
	toggleWindow
)

// With NOTIFYICON_VERSION_4 the shell can deliver both mouse-up and
// NIN_SELECT. Use only the latter, and eat the release after a double-click.
func (c *iconClick) event(v4 bool, w, l uintptr) clickAction {
	if v4 && uint16(l>>16) != iconID || !v4 && w != iconID {
		return ignoreClick
	}
	switch uint16(l) {
	case 0x201: // WM_LBUTTONDOWN
		c.skipUp = false
	case 0x203: // WM_LBUTTONDBLCLK
		c.skipUp = true
		return toggleWindow
	}
	if !activated(v4, w, l) {
		return ignoreClick
	}
	if uint16(l) == 0x400 || uint16(l) == 0x202 {
		if c.skipUp {
			c.skipUp = false
			return ignoreClick
		}
		if c.armed {
			return toggleWindow // shells which send two selections only
		}
		return delayMenu
	}
	c.skipUp = false
	return immediateMenu
}

func (t *tray) cancelClick() {
	if t.click.armed {
		killTimer.Call(t.hwnd, t.click.id)
		t.click.armed = false
	}
}

func (t *tray) iconEvent(w, l uintptr) {
	action := t.click.event(t.version4, w, l)
	if action == ignoreClick {
		return
	}
	t.cancelClick()
	if action == toggleWindow {
		t.pending = nil
		if err := startMainWindow(true); err != nil {
			messageBox.Call(t.hwnd, uintptr(unsafe.Pointer(wide("无法打开主窗口，请重新打开懒狼。"))), uintptr(unsafe.Pointer(wide("懒狼"))), 0x40)
		}
		return
	}
	pos := cursorPosition()
	if t.version4 && uint32(w) != 0xffffffff {
		pos = point{int32(int16(w)), int32(int16(w >> 16))}
	}
	req := menuRequest{point: pos, keyboard: keyboardActivation(t.version4, w, l)}
	if action == delayMenu {
		delay, _, _ := doubleClickTime.Call()
		t.click.id++
		if id, _, _ := setTimer.Call(t.hwnd, t.click.id, delay, 0); id != 0 {
			t.click.menu, t.click.armed = req, true
			return
		}
	}
	t.openMenu(req)
}

func (t *tray) begin(a action) {
	if t.working != 0 || t.exiting {
		return
	}
	t.working = a
	if a == refresh {
		t.stale = false
	}
	if a != refresh {
		t.shell(nimModify)
	}
	// Only the GUI goroutine accesses tray state. PostMessage carries no Go
	// pointers, tokens, profile names or service output.
	hwnd, work, done, shown := t.hwnd, t.commands, t.completed, t.state
	go func() {
		done <- work.selectAction(a, shown)
		postMessage.Call(hwnd, wmCompleted, 0, 0)
	}()
}

func (t *tray) tip() string {
	if text := t.working.progress(); text != "" {
		return text
	}
	// An unavailable subscription must not leave a stale phase on hover.
	// The menu still takes a fresh snapshot on every explicit open.
	if !t.watching {
		return "点击查看状态"
	}
	return t.state.label
}

func (t *tray) statusChanged() {
	if !t.exiting {
		t.stale = true
		t.refreshIfStale()
	}
}

// A handshake can arrive during a command or even while TrackPopupMenu
// dispatches messages. Never let a silent read consume a user selection.
func (t *tray) refreshIfStale() {
	if t.stale && !t.popup && !t.exiting && t.working == 0 {
		t.begin(refresh)
	}
}

func (t *tray) finish() {
	select {
	case result := <-t.completed:
		t.working = 0
		if t.exiting {
			destroyWindow.Call(t.hwnd)
			return
		}
		t.state = result.snapshot
		t.shell(nimModify)
		defer t.refreshIfStale()
		if pos := t.pending; pos != nil {
			if t.stale {
				return // take another snapshot before offering menu actions
			}
			t.pending = nil
			t.showMenu(*pos)
		} else if result.message != "" {
			t.popup = true
			messageBox.Call(t.hwnd, uintptr(unsafe.Pointer(wide(result.message))), uintptr(unsafe.Pointer(wide("懒狼"))), 0x40)
			t.popup = false
		}
	default:
	}
}

func (t *tray) quit() {
	t.exiting = true
	t.removeIcon()
	// Do not terminate a user-requested restart between its stop and start.
	if t.working != connect && t.working != disconnect && t.working != reconnect {
		destroyWindow.Call(t.hwnd)
	}
}

func (t *tray) showMenu(pos menuRequest) {
	if windows.GetForegroundWindow() != windows.HWND(t.hwnd) {
		return
	}
	t.popup = true
	defer func() {
		t.popup = false
		t.refreshIfStale()
	}()
	h, _, _ := createPopupMenu.Call()
	if h == 0 {
		return
	}
	defer destroyMenu.Call(h)
	items := menu(t.state, t.working)
	for _, item := range items {
		var flags uintptr
		if item.label == "" {
			flags = 0x800 // MF_SEPARATOR
		} else if !item.enabled {
			flags = 1 // MF_GRAYED
		}
		if ok, _, _ := appendMenu.Call(h, flags, uintptr(item.id), uintptr(unsafe.Pointer(wide(item.label)))); ok == 0 {
			return
		}
	}
	// TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON. Never dispatch
	// commands sent by an unrelated process via WM_COMMAND.
	t.tracking = true
	id, _, _ := trackMenu.Call(h, 0x100|0x80|2, uintptr(pos.x), uintptr(pos.y), 0, t.hwnd, 0)
	t.tracking = false
	postMessage.Call(t.hwnd, 0, 0, 0)
	if t.exiting {
		return
	}
	// Giving keyboard focus to the icon after a mouse click makes Explorer
	// show a stationary tooltip that can outlive the handshake. Also avoid
	// taking focus back when the user clicked another window to dismiss us.
	if pos.returnFocus(action(id), windows.GetForegroundWindow() == windows.HWND(t.hwnd)) {
		t.shell(nimSetFocus)
	}
	for _, item := range items {
		if !item.enabled || uintptr(item.id) != id {
			continue
		}
		if item.id == exitTray {
			t.quit()
		} else {
			t.begin(item.id)
		}
		return
	}
}

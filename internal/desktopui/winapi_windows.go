//go:build windows

package desktopui

import (
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user                = windows.NewLazySystemDLL("user32.dll")
	gdi                 = windows.NewLazySystemDLL("gdi32.dll")
	kernel              = windows.NewLazySystemDLL("kernel32.dll")
	common              = windows.NewLazySystemDLL("comdlg32.dll")
	shell               = windows.NewLazySystemDLL("shell32.dll")
	registerClass       = user.NewProc("RegisterClassExW")
	createWindow        = user.NewProc("CreateWindowExW")
	defWindowProc       = user.NewProc("DefWindowProcW")
	destroyWindow       = user.NewProc("DestroyWindow")
	getMessage          = user.NewProc("GetMessageW")
	translateMessage    = user.NewProc("TranslateMessage")
	dispatchMessage     = user.NewProc("DispatchMessageW")
	isDialogMessage     = user.NewProc("IsDialogMessageW")
	postMessage         = user.NewProc("PostMessageW")
	sendMessage         = user.NewProc("SendMessageW")
	postQuit            = user.NewProc("PostQuitMessage")
	showWindow          = user.NewProc("ShowWindow")
	updateWindow        = user.NewProc("UpdateWindow")
	getClientRect       = user.NewProc("GetClientRect")
	monitorFromWindow   = user.NewProc("MonitorFromWindow")
	getMonitorInfo      = user.NewProc("GetMonitorInfoW")
	systemParameters    = user.NewProc("SystemParametersInfoW")
	moveWindow          = user.NewProc("MoveWindow")
	setWindowPos        = user.NewProc("SetWindowPos")
	setWindowText       = user.NewProc("SetWindowTextW")
	getWindowText       = user.NewProc("GetWindowTextW")
	getWindowTextLength = user.NewProc("GetWindowTextLengthW")
	enableWindow        = user.NewProc("EnableWindow")
	isWindowEnabled     = user.NewProc("IsWindowEnabled")
	getControlID        = user.NewProc("GetDlgCtrlID")
	setFocus            = user.NewProc("SetFocus")
	getFocus            = user.NewProc("GetFocus")
	getParent           = user.NewProc("GetParent")
	invalidateRect      = user.NewProc("InvalidateRect")
	beginPaint          = user.NewProc("BeginPaint")
	endPaint            = user.NewProc("EndPaint")
	fillRect            = user.NewProc("FillRect")
	drawText            = user.NewProc("DrawTextW")
	drawFocusRect       = user.NewProc("DrawFocusRect")
	messageBox          = user.NewProc("MessageBoxW")
	loadCursor          = user.NewProc("LoadCursorW")
	loadIcon            = user.NewProc("LoadIconW")
	loadImage           = user.NewProc("LoadImageW")
	sendMessageTimeout  = user.NewProc("SendMessageTimeoutW")
	getDPI              = user.NewProc("GetDpiForWindow")
	setDPIAware         = user.NewProc("SetProcessDpiAwarenessContext")
	openClipboard       = user.NewProc("OpenClipboard")
	closeClipboard      = user.NewProc("CloseClipboard")
	emptyClipboard      = user.NewProc("EmptyClipboard")
	setClipboard        = user.NewProc("SetClipboardData")
	createBrush         = gdi.NewProc("CreateSolidBrush")
	createFont          = gdi.NewProc("CreateFontW")
	createCompatibleDC  = gdi.NewProc("CreateCompatibleDC")
	deleteDC            = gdi.NewProc("DeleteDC")
	enumFontFamilies    = gdi.NewProc("EnumFontFamiliesExW")
	deleteObject        = gdi.NewProc("DeleteObject")
	selectObject        = gdi.NewProc("SelectObject")
	setTextColor        = gdi.NewProc("SetTextColor")
	setBKColor          = gdi.NewProc("SetBkColor")
	setBKMode           = gdi.NewProc("SetBkMode")
	getStockObject      = gdi.NewProc("GetStockObject")
	roundRect           = gdi.NewProc("RoundRect")
	polygonGDI          = gdi.NewProc("Polygon")
	moveToEx            = gdi.NewProc("MoveToEx")
	lineTo              = gdi.NewProc("LineTo")
	createPen           = gdi.NewProc("CreatePen")
	globalAlloc         = kernel.NewProc("GlobalAlloc")
	globalLock          = kernel.NewProc("GlobalLock")
	globalUnlock        = kernel.NewProc("GlobalUnlock")
	globalFree          = kernel.NewProc("GlobalFree")
	moduleHandle        = kernel.NewProc("GetModuleHandleW")
	getLanguage         = kernel.NewProc("GetUserDefaultUILanguage")
	getOpenFileName     = common.NewProc("GetOpenFileNameW")
	openFileError       = common.NewProc("CommDlgExtendedError")
	shellExecute        = shell.NewProc("ShellExecuteW")
)

type rect struct{ left, top, right, bottom int32 }
type point struct{ x, y int32 }
type monitorInfo struct {
	size          uint32
	monitor, work rect
	flags         uint32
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
type paintStruct struct {
	dc              uintptr
	erase           int32
	paint           rect
	restore, update int32
	reserved        [32]byte
}
type drawItem struct {
	controlType, controlID, itemID, action, state uint32
	hwnd, dc                                      uintptr
	bounds                                        rect
	data                                          uintptr
}
type minMaxInfo struct{ reserved, maxSize, maxPosition, minTrack, maxTrack point }
type logFont struct {
	height, width, escapement, orientation, weight       int32
	italic, underline, strikeOut, charset                byte
	outPrecision, clipPrecision, quality, pitchAndFamily byte
	face                                                 [32]uint16
}

// Query installed faces so Windows does not silently substitute a serif font
// when a language pack lacks the preferred UI font. This does not install fonts.
func uiFontFace() string {
	dc, _, _ := createCompatibleDC.Call(0)
	if dc == 0 {
		return "Segoe UI"
	}
	defer deleteDC.Call(dc)
	found := false
	callback := syscall.NewCallback(func(_, _, _, _ uintptr) uintptr { found = true; return 0 })
	for _, face := range []string{"Microsoft YaHei UI", "Microsoft YaHei", "DengXian", "SimHei", "Segoe UI"} {
		query := logFont{charset: 1}
		copy(query.face[:], syscall.StringToUTF16(face))
		found = false
		enumFontFamilies.Call(dc, uintptr(unsafe.Pointer(&query)), callback, 0, 0)
		if found {
			return face
		}
	}
	return "Segoe UI"
}

type openFile struct {
	size                        uint32
	owner, instance             uintptr
	filter, customFilter        *uint16
	maxCustom, filterIndex      uint32
	file                        *uint16
	maxFile                     uint32
	fileTitle                   *uint16
	maxFileTitle                uint32
	initialDir, title           *uint16
	flags                       uint32
	fileOffset, extensionOffset uint16
	defaultExtension            *uint16
	customData, hook            uintptr
	template                    *uint16
	reserved                    uintptr
	reserved2, flagsEx          uint32
}

func utf(s string) *uint16   { p, _ := windows.UTF16PtrFromString(s); return p }
func signed(n int32) uintptr { return uintptr(int64(n)) }

// nativeMemory decodes an address supplied by Windows (message lParam or
// GlobalLock). Windows keeps that memory alive for the documented callback/lock
// lifetime. This must never be used to round-trip a Go allocation.
func nativeMemory(address uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&address))
}
func truth(v bool) uintptr {
	if v {
		return 1
	}
	return 0
}
func color(r, g, b byte) uintptr  { return uintptr(r) | uintptr(g)<<8 | uintptr(b)<<16 }
func setText(h uintptr, s string) { setWindowText.Call(h, uintptr(unsafe.Pointer(utf(s)))) }
func textOf(h uintptr, max int) string {
	n, _, _ := getWindowTextLength.Call(h)
	if n > uintptr(max) {
		return ""
	}
	buf := make([]uint16, int(n)+1)
	getWindowText.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf)
}
func enabled(h uintptr, yes bool) { enableWindow.Call(h, truth(yes)) }
func visible(h uintptr, yes bool) {
	mode := uintptr(0)
	if yes {
		mode = 5
	}
	showWindow.Call(h, mode)
}
func paintText(dc uintptr, text string, box rect, font, ink uintptr, flags uintptr) {
	old, _, _ := selectObject.Call(dc, font)
	setBKMode.Call(dc, 1)
	setTextColor.Call(dc, ink)
	p := utf(text)
	drawText.Call(dc, uintptr(unsafe.Pointer(p)), ^uintptr(0), uintptr(unsafe.Pointer(&box)), flags|0x800) // DT_NOPREFIX
	selectObject.Call(dc, old)
}
func rounded(dc uintptr, box rect, brush uintptr, radius int32) {
	old, _, _ := selectObject.Call(dc, brush)
	nullPen, _, _ := getStockObject.Call(8)
	oldPen, _, _ := selectObject.Call(dc, nullPen)
	roundRect.Call(dc, signed(box.left), signed(box.top), signed(box.right), signed(box.bottom), signed(radius), signed(radius))
	selectObject.Call(dc, oldPen)
	selectObject.Call(dc, old)
}

func copyText(owner uintptr, s string) error {
	b, err := windows.UTF16FromString(s)
	if err != nil {
		return err
	}
	ok, _, _ := openClipboard.Call(owner)
	if ok == 0 {
		return errors.New("clipboard busy")
	}
	defer closeClipboard.Call()
	h, _, _ := globalAlloc.Call(0x42, uintptr(len(b)*2))
	if h == 0 {
		return errors.New("clipboard allocation")
	}
	p, _, _ := globalLock.Call(h)
	if p == 0 {
		globalFree.Call(h)
		return errors.New("clipboard lock")
	}
	copy(unsafe.Slice((*uint16)(nativeMemory(p)), len(b)), b)
	globalUnlock.Call(h)
	emptyClipboard.Call()
	ok, _, _ = setClipboard.Call(13, h)
	if ok == 0 {
		globalFree.Call(h)
		return errors.New("clipboard write")
	}
	runtime.KeepAlive(b)
	return nil
}

func pickConfig(owner uintptr) (string, error) {
	return pickFile(owner, "导入连接配置", "WireGuard 配置 (*.conf)", "*.conf")
}

func pickIdentity(owner uintptr) (string, error) {
	return pickFile(owner, "选择 SSH 私钥文件", "所有文件", "*.*")
}

func pickFile(owner uintptr, title, label, pattern string) (string, error) {
	buf := make([]uint16, 32768)
	filter, _ := syscall.UTF16FromString(label)
	patternUTF16, _ := syscall.UTF16FromString(pattern)
	filter = append(append(filter, patternUTF16...), 0)
	o := openFile{owner: owner, title: utf(title), filter: &filter[0], file: &buf[0], maxFile: uint32(len(buf)), flags: 0x00080000 | 0x1000 | 0x800 | 0x8 | 0x02000000}
	o.size = uint32(unsafe.Sizeof(o))
	ok, _, _ := getOpenFileName.Call(uintptr(unsafe.Pointer(&o)))
	if ok == 0 {
		code, _, _ := openFileError.Call()
		if code != 0 {
			return "", errors.New("file dialog failed")
		}
		return "", nil
	}
	return windows.UTF16ToString(buf), nil
}

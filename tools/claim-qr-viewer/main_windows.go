//go:build windows

// claim-qr-viewer is a private, local-only acceptance helper, not product code.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user             = windows.NewLazySystemDLL("user32.dll")
	gdi              = windows.NewLazySystemDLL("gdi32.dll")
	dwm              = windows.NewLazySystemDLL("dwmapi.dll")
	kernel           = windows.NewLazySystemDLL("kernel32.dll")
	registerClass    = user.NewProc("RegisterClassExW")
	unregisterClass  = user.NewProc("UnregisterClassW")
	createWindow     = user.NewProc("CreateWindowExW")
	defWindowProc    = user.NewProc("DefWindowProcW")
	destroyWindow    = user.NewProc("DestroyWindow")
	getMessage       = user.NewProc("GetMessageW")
	translateMessage = user.NewProc("TranslateMessage")
	dispatchMessage  = user.NewProc("DispatchMessageW")
	postQuit         = user.NewProc("PostQuitMessage")
	setTimer         = user.NewProc("SetTimer")
	killTimer        = user.NewProc("KillTimer")
	showWindow       = user.NewProc("ShowWindow")
	beginPaint       = user.NewProc("BeginPaint")
	endPaint         = user.NewProc("EndPaint")
	fillRect         = user.NewProc("FillRect")
	drawText         = user.NewProc("DrawTextW")
	setAffinity      = user.NewProc("SetWindowDisplayAffinity")
	getAffinity      = user.NewProc("GetWindowDisplayAffinity")
	setLayered       = user.NewProc("SetLayeredWindowAttributes")
	composition      = dwm.NewProc("DwmIsCompositionEnabled")
	setDIBits        = gdi.NewProc("SetDIBitsToDevice")
)

type rect struct{ left, top, right, bottom int32 }
type point struct{ x, y int32 }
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
type bitmapHeader struct {
	size                   uint32
	width, height          int32
	planes, bits           uint16
	compression, imageSize uint32
	xppm, yppm             int32
	used, important        uint32
}
type viewer struct {
	hwnd      uintptr
	pixels    []byte
	side      int
	protected bool
	failed    bool
}

func utf(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

func main() {
	fs := flag.NewFlagSet("claim-qr-viewer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", "", "current desktop-acceptance scratch directory")
	if fs.Parse(os.Args[1:]) != nil || fs.NArg() != 0 {
		fmt.Println("viewer_refused")
		os.Exit(1)
	}
	if run(*root) != nil {
		fmt.Println("viewer_refused")
		os.Exit(1)
	}
	fmt.Println("viewer_closed")
}

func run(root string) error {
	claim, err := loadClaim(root)
	if err != nil {
		return errInput
	}
	defer clear(claim)
	pixels, side, err := makePixels(claim)
	clear(claim)
	if err != nil {
		return errInput
	}
	defer clear(pixels)
	return show(&viewer{pixels: pixels, side: side})
}

func compositionEnabled() bool {
	var enabled int32
	result, _, _ := composition.Call(uintptr(unsafe.Pointer(&enabled)))
	return int32(result) >= 0 && enabled != 0
}

func affinityConfirmed(hwnd uintptr) bool {
	var value uint32
	ok, _, _ := getAffinity.Call(hwnd, uintptr(unsafe.Pointer(&value)))
	return ok != 0 && (value == 0x11 || value == 0x1) && compositionEnabled()
}

// This is deliberately fail-closed. The window remains hidden and WM_PAINT
// cannot use the pixels until both the set and readback have succeeded.
func protect(hwnd uintptr) bool {
	if !compositionEnabled() {
		return false
	}
	for _, value := range []uintptr{0x11, 0x1} {
		ok, _, _ := setAffinity.Call(hwnd, value)
		if ok != 0 && affinityConfirmed(hwnd) {
			return true
		}
	}
	return false
}

func show(v *viewer) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for _, p := range []*windows.LazyProc{setAffinity, getAffinity, setLayered, composition} {
		if p.Find() != nil {
			return errInput
		}
	}
	user.NewProc("SetProcessDPIAware").Call()
	instance, _, _ := kernel.NewProc("GetModuleHandleW").Call(0)
	name := utf("LazyWolfPrivateClaimQR")
	callback := syscall.NewCallback(v.windowProc)
	cls := windowClass{size: uint32(unsafe.Sizeof(windowClass{})), proc: callback, instance: instance, name: name, background: 6}
	if ok, _, _ := registerClass.Call(uintptr(unsafe.Pointer(&cls))); ok == 0 {
		return errInput
	}
	defer unregisterClass.Call(uintptr(unsafe.Pointer(name)), instance)
	const style = 0x00c80000 // caption + system close menu; no WS_VISIBLE
	box := rect{right: int32(v.side + 48), bottom: int32(v.side + 84)}
	if ok, _, _ := user.NewProc("AdjustWindowRectEx").Call(uintptr(unsafe.Pointer(&box)), style, 0, 0x80000); ok == 0 {
		return errInput
	}
	width, height := box.right-box.left, box.bottom-box.top
	var work rect
	if ok, _, _ := user.NewProc("SystemParametersInfoW").Call(0x30, 0, uintptr(unsafe.Pointer(&work)), 0); ok == 0 || width > work.right-work.left || height > work.bottom-work.top {
		return errInput
	}
	x, y := work.left+(work.right-work.left-width)/2, work.top+(work.bottom-work.top-height)/2
	v.hwnd, _, _ = createWindow.Call(0x80000, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(utf("懒狼 · 临时扫码（2 分钟后关闭）"))), style,
		uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0, 0, instance, 0)
	if v.hwnd == 0 {
		return errInput
	}
	defer func() {
		if v.hwnd != 0 {
			destroyWindow.Call(v.hwnd)
		}
	}()
	if ok, _, _ := setLayered.Call(v.hwnd, 0, 255, 2); ok == 0 || !protect(v.hwnd) {
		return errInput
	}
	v.protected = true
	if id, _, _ := setTimer.Call(v.hwnd, 1, 120000, 0); id == 0 {
		return errInput
	}
	showWindow.Call(v.hwnd, 5)
	var msg message
	for {
		result, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(result) < 0 {
			return errInput
		}
		if result == 0 {
			break
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
	runtime.KeepAlive(v.pixels)
	if v.failed {
		return errInput
	}
	return nil
}

func (v *viewer) windowProc(hwnd uintptr, msg uint32, w, l uintptr) uintptr {
	switch msg {
	case 0x10, 0x113: // WM_CLOSE / one-shot WM_TIMER
		destroyWindow.Call(hwnd)
		return 0
	case 0x100: // Esc closes only this helper.
		if w == 27 {
			destroyWindow.Call(hwnd)
			return 0
		}
	case 0x31e: // DWM composition changed: close instead of weakening capture protection.
		v.failed = true
		destroyWindow.Call(hwnd)
		return 0
	case 0x2: // WM_DESTROY
		v.protected = false
		killTimer.Call(hwnd, 1)
		clear(v.pixels)
		v.hwnd = 0
		postQuit.Call(0)
		return 0
	case 0xf: // WM_PAINT
		var ps paintStruct
		dc, _, _ := beginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		fillRect.Call(dc, uintptr(unsafe.Pointer(&ps.paint)), 6)
		ok := v.protected && affinityConfirmed(hwnd)
		if ok {
			label := utf("请用懒狼扫描；识别后关闭此窗口")
			textBox := rect{left: 16, top: 12, right: int32(v.side + 32), bottom: 42}
			drawText.Call(dc, uintptr(unsafe.Pointer(label)), ^uintptr(0), uintptr(unsafe.Pointer(&textBox)), 0x821)
			b := bitmapHeader{size: 40, width: int32(v.side), height: -int32(v.side), planes: 1, bits: 32, imageSize: uint32(len(v.pixels))}
			rows, _, _ := setDIBits.Call(dc, 24, 52, uintptr(v.side), uintptr(v.side), 0, 0, 0, uintptr(v.side), uintptr(unsafe.Pointer(&v.pixels[0])), uintptr(unsafe.Pointer(&b)), 0)
			ok = rows == uintptr(v.side)
		}
		endPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		if v.protected && !ok {
			v.failed = true
			destroyWindow.Call(hwnd)
		}
		return 0
	}
	result, _, _ := defWindowProc.Call(hwnd, uintptr(msg), w, l)
	return result
}

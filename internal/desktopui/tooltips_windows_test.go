//go:build windows

package desktopui

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Exercise the actual common control while its owner and tool stay hidden.
// Nothing sends mouse/activation messages, opens a dialog, or starts a tunnel.
func TestTooltipRetainsUnicodeTextAndReleasesNativeLifetime(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	instance, _, _ := moduleHandle.Call(0)
	owner, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(utf("STATIC"))), 0, 0,
		0, 0, 300, 200, 0, 0, instance, 0)
	if owner == 0 {
		t.Fatal("hidden tooltip owner unavailable")
	}
	defer destroyWindow.Call(owner)
	button, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(utf("BUTTON"))), 0, 0x40000000,
		0, 0, 100, 30, owner, 0, instance, 0)
	if button == 0 {
		t.Fatal("hidden tooltip tool unavailable")
	}
	focusBefore, _, _ := getFocus.Call()
	m, err := newTooltipManager(owner, 144)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err := m.Add(button, refreshHint); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	readText := func() string {
		buffer := make([]uint16, 256)
		info := tooltipInfo{owner: owner, id: button, text: &buffer[0]}
		info.size = tooltipInfoSize
		sendMessage.Call(m.hwnd, 0x0400+56, uintptr(len(buffer)), uintptr(unsafe.Pointer(&info))) // TTM_GETTEXTW
		return windows.UTF16ToString(buffer)
	}
	if readText() != refreshHint {
		t.Fatal("native tooltip lost its retained Unicode text")
	}
	if err := m.Add(button, "仅删除这台电脑保存的连接。"); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	if readText() != "仅删除这台电脑保存的连接。" {
		t.Fatal("native tooltip did not replace its previous text")
	}
	replaced := m.texts[button]
	if err := m.Add(button, "仅删除这台电脑保存的连接。"); err != nil {
		t.Fatal(err)
	}
	if m.texts[button] != replaced {
		t.Fatal("identical tooltip text rebuilt its retained buffer")
	}
	count, _, _ := sendMessage.Call(m.hwnd, 0x0400+13, 0, 0) // TTM_GETTOOLCOUNT
	if count != 1 || len(m.texts) != 1 {
		t.Fatal("replacing guidance registered a duplicate tooltip")
	}
	for _, tc := range []struct {
		dpi   int32
		width uintptr
	}{{96, 300}, {144, 450}, {192, 600}, {0, 300}} {
		m.SetDPI(tc.dpi)
		width, _, _ := sendMessage.Call(m.hwnd, 0x0400+25, 0, 0) // TTM_GETMAXTIPWIDTH
		if width != tc.width {
			t.Fatalf("tooltip width at %d DPI = %d, want %d", tc.dpi, width, tc.width)
		}
	}
	if err := m.Add(owner, "outside child"); err == nil {
		t.Fatal("tooltip accepted a non-child control")
	}
	if err := m.Add(button, "invalid\x00text"); err == nil {
		t.Fatal("tooltip accepted a truncated string")
	}
	focusAfter, _, _ := getFocus.Call()
	visibleNow, _, _ := user.NewProc("IsWindowVisible").Call(m.hwnd)
	if focusBefore != focusAfter || visibleNow != 0 {
		t.Fatal("tooltip registration showed a window or changed focus")
	}
	handle := m.hwnd
	m.Close()
	m.Close()
	m.SetDPI(192)
	valid, _, _ := tooltipIsWindow.Call(handle)
	if valid != 0 || m.hwnd != 0 || len(m.texts) != 0 {
		t.Fatal("tooltip native window or pinned text survived Close")
	}
	if err := m.Add(button, "closed"); err == nil {
		t.Fatal("closed tooltip accepted registration")
	}
	// Parent teardown may destroy an owned tooltip before our final Close.
	// That path must still release its retained buffers without a stale HWND.
	auto, err := newTooltipManager(owner, 96)
	if err != nil {
		t.Fatal(err)
	}
	defer auto.Close()
	if err := auto.Add(button, "退出时清理提示"); err != nil {
		t.Fatal(err)
	}
	destroyWindow.Call(owner)
	auto.Close()
	if auto.hwnd != 0 || len(auto.texts) != 0 {
		t.Fatal("parent destruction retained tooltip resources")
	}
	runtime.GC()
}

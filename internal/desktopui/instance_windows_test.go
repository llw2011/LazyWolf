package desktopui

import (
	"context"
	"crypto/rand"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestMainWindowRequests(t *testing.T) {
	dir := t.TempDir()
	if mainWindowClass("one", dir) == mainWindowClass("two", dir) ||
		mainWindowClass("one", dir) == mainWindowClass("one", t.TempDir()) {
		t.Fatal("window namespace is not isolated")
	}
	for _, tc := range []struct {
		toggle, visible, mini, enabled bool
		want                           uintptr
	}{
		{true, true, false, true, 0},
		{true, false, false, true, 5},
		{true, true, true, true, 9},
		{true, true, false, false, 5},
		{false, true, false, true, 5},
		{false, false, false, true, 5},
		{false, true, true, true, 9},
	} {
		if mode := mainShowMode(tc.toggle, tc.visible, tc.mini, tc.enabled); mode != tc.want {
			t.Fatalf("mode %d for %+v", mode, tc)
		}
	}
	msg, w, l := mainRequest(false, "one")
	_, x, y := mainRequest(false, "two")
	if msg != wmMainSSH || w == x && l == y {
		t.Fatal("SSH shortcut lost its identity")
	}
	a := application{hwnd: 123}
	a.restarting.Store(true)
	if a.recallWindow(123, wmMainShow, 0, 0) != 2 {
		t.Fatal("OTA launch was absorbed by outgoing UI")
	}
}

// Exercise actual HWND discovery and visibility in an isolated, never
// displayed desktop. No shell, installed client or active desktop is used.
func TestMainWindowReuseAndToggle(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	threadDesktop := user.NewProc("GetThreadDesktop")
	setDesktop := user.NewProc("SetThreadDesktop")
	old, _, _ := threadDesktop.Call(uintptr(windows.GetCurrentThreadId()))
	if old == 0 {
		t.Skip("no GUI desktop")
	}
	const access = 0x0001 | 0x0002 | 0x0040 | 0x0080
	if name := os.Getenv("LAZYWOLF_TEST_RECALL_DESKTOP"); name != "" {
		if !strings.HasPrefix(name, "LazyWolfTest") || strings.ContainsAny(name, "/\\") {
			t.Fatal("invalid test desktop")
		}
		desk, _, err := user.NewProc("OpenDesktopW").Call(uintptr(unsafe.Pointer(utf(name))), 0, 0, access)
		if desk == 0 {
			t.Fatal(err)
		}
		defer user.NewProc("CloseDesktop").Call(desk)
		if ok, _, e := setDesktop.Call(desk); ok == 0 {
			t.Fatal(e)
		}
		defer setDesktop.Call(old)
		dir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		gate, err := claimWindow(dir, false, "")
		if gate != nil {
			gate.release()
			t.Fatal("second process acquired the window")
		}
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	name := "LazyWolfTest" + rand.Text()
	desk, _, err := user.NewProc("CreateDesktopW").Call(uintptr(unsafe.Pointer(utf(name))), 0, 0, 0, access, 0)
	if desk == 0 {
		t.Skipf("private GUI desktop unavailable: %v", err)
	}
	defer user.NewProc("CloseDesktop").Call(desk)
	if ok, _, e := setDesktop.Call(desk); ok == 0 {
		t.Skipf("cannot attach private GUI thread: %v", e)
	}
	defer setDesktop.Call(old)
	if now, _, _ := threadDesktop.Call(uintptr(windows.GetCurrentThreadId())); now != desk || now == old {
		t.Fatal("test window must never use the interactive desktop")
	}
	dir := t.TempDir()
	gate, e := claimWindow(dir, false, "")
	if e != nil || gate == nil {
		t.Fatalf("first claim: %v", e)
	}
	defer gate.release()
	a := &application{page: "add"}
	var requests int
	proc := syscall.NewCallback(func(hwnd uintptr, msg uint32, w, l uintptr) uintptr {
		if msg == wmMainShow || msg == wmMainToggle {
			requests++
			return a.recallWindow(hwnd, msg, w, l)
		}
		res, _, _ := defWindowProc.Call(hwnd, uintptr(msg), w, l)
		return res
	})
	module, _, _ := moduleHandle.Call(0)
	wc := windowClass{proc: proc, instance: module, name: utf(gate.class)}
	wc.size = uint32(unsafe.Sizeof(wc))
	atom, _, err := registerClass.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 {
		t.Fatal(err)
	}
	defer user.NewProc("UnregisterClassW").Call(atom, module)
	a.hwnd, _, err = createWindow.Call(0, uintptr(unsafe.Pointer(wc.name)), 0, 0x00cf0000, 0, 0, 100, 100, 0, 0, module, 0)
	if a.hwnd == 0 {
		t.Fatal(err)
	}
	defer destroyWindow.Call(a.hwnd)
	// Race independent launches while the first process still holds the
	// startup gate. A same-thread mutex acquisition alone is reentrant.
	const launches, done = 4, 0x81fe
	results := make(chan error, launches)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < launches; i++ {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestMainWindowReuseAndToggle$")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "LAZYWOLF_TEST_RECALL_DESKTOP="+name)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func(hwnd uintptr) {
			results <- cmd.Wait()
			postMessage.Call(hwnd, done, 0, 0)
		}(a.hwnd)
	}
	gate.release()
	for remaining := launches; remaining > 0; {
		var m message
		n, _, e := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(n) <= 0 {
			t.Fatalf("message loop: %v", e)
		}
		if m.hwnd == a.hwnd && m.id == done {
			if err := <-results; err != nil {
				t.Errorf("recall process: %v", err)
			}
			remaining--
			continue
		}
		dispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
	if requests != launches {
		t.Fatalf("delivered %d of %d requests", requests, launches)
	}
	verify := func(toggle, wantVisible bool) {
		t.Helper()
		next, e := claimWindow(dir, toggle, "")
		if next != nil {
			next.release()
			t.Fatal("duplicate main window allowed")
		}
		visible, _, _ := mainVisible.Call(a.hwnd)
		mini, _, _ := mainIconic.Call(a.hwnd)
		if e != nil || (visible != 0) != wantVisible || mini != 0 || a.page != "add" {
			t.Fatalf("visible=%v minimized=%v %v", visible, mini, e)
		}
	}
	for i := 0; i < 12; i++ {
		verify(false, true)
	}
	verify(true, false)
	verify(true, true)
	showWindow.Call(a.hwnd, 6)
	verify(true, true)
	verify(true, false)
	verify(false, true)
}

//go:build windows

// Package winelevate waits for an explicitly requested Windows administrator
// action. Callers are responsible for validating the executable and arguments.
package winelevate

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var elevateSetup = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

type executeInfo struct {
	Size, Mask              uint32
	Window                  uintptr
	Verb, File, Params, Dir *uint16
	Show                    int32
	Instance, IDList        uintptr
	Class                   *uint16
	ClassKey                uintptr
	HotKey                  uint32
	Icon                    uintptr
	Process                 windows.Handle
}

func Run(hwnd uintptr, exe, args string, started func()) (uint32, error) {
	if !filepath.IsAbs(exe) {
		return 0, errors.New("程序路径无效")
	}
	// NOCLOSEPROCESS | NOASYNC | FLAG_NO_UI | NO_CONSOLE. Only UAC is interactive.
	info := executeInfo{Mask: 0x40 | 0x100 | 0x400 | 0x8000, Window: hwnd, Show: windows.SW_HIDE}
	info.Size = uint32(unsafe.Sizeof(info))
	info.Verb, _ = windows.UTF16PtrFromString("runas")
	info.File, _ = windows.UTF16PtrFromString(exe)
	info.Dir, _ = windows.UTF16PtrFromString(filepath.Dir(exe))
	info.Params, _ = windows.UTF16PtrFromString(args)
	if info.File == nil || info.Params == nil || info.Dir == nil {
		return 0, errors.New("程序路径无效")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil || err == syscall.Errno(1) {
		defer windows.CoUninitialize()
	}
	ok, _, err := elevateSetup.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 || info.Process == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return 0, context.Canceled
		}
		return 0, errors.New("需要 Windows 管理员确认")
	}
	defer windows.CloseHandle(info.Process)
	if started != nil {
		started()
	}
	wait, err := windows.WaitForSingleObject(info.Process, windows.INFINITE)
	var code uint32
	if err != nil || wait != windows.WAIT_OBJECT_0 || windows.GetExitCodeProcess(info.Process, &code) != nil {
		return 0, errors.New("无法确认管理员操作结果")
	}
	return code, nil
}

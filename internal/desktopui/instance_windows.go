package desktopui

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmMainShow = 0x8041 + iota
	wmMainToggle
	wmMainSSH
)

var (
	findMainWindow = user.NewProc("FindWindowW")
	mainVisible    = user.NewProc("IsWindowVisible")
	mainIconic     = user.NewProc("IsIconic")
	mainPopup      = user.NewProc("GetLastActivePopup")
	foregroundMain = user.NewProc("SetForegroundWindow")
)

// Serialize discovery through the first ShowWindow. The mutex is local to
// the interactive session, and independent of the tray and SCM processes.
// Wait and release must both run on the locked UI thread.
type windowGate struct {
	class string
	mutex windows.Handle
}

func mainWindowClass(sid, dir string) string {
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	sum := sha256.Sum256([]byte(sid + "\x00" + strings.ToLower(filepath.Clean(dir))))
	return "LazyWolfDesktopWindow." + hex.EncodeToString(sum[:16])
}

func (g *windowGate) release() {
	if g.mutex != 0 {
		_ = windows.ReleaseMutex(g.mutex)
		_ = windows.CloseHandle(g.mutex)
		g.mutex = 0
	}
}

func claimWindow(dir string, toggle bool, sshID string) (*windowGate, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	class := mainWindowClass(u.User.Sid.String(), dir)
	m, err := windows.CreateMutex(nil, false, utf("Local\\"+class))
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil, err
	}
	result, err := windows.WaitForSingleObject(m, 12000)
	if err != nil || result != windows.WAIT_OBJECT_0 && result != windows.WAIT_ABANDONED {
		_ = windows.CloseHandle(m)
		// A slow first launch must never spawn a second UI.
		return nil, err
	}
	g := &windowGate{class, m}
	h, _, _ := findMainWindow.Call(uintptr(unsafe.Pointer(utf(class))), 0)
	if h == 0 {
		return g, nil
	}
	if notifyMain(h, toggle, sshID) {
		g.release()
		return nil, nil
	}
	// The previous process exited after a close or an OTA handoff. Only
	// this caller owns startup, even when several shortcuts raced.
	return g, nil
}

// Transfer only a display request for an existing SSH or browser service,
// never commands, paths, or launch targets.
func mainRequest(toggle bool, sshID string) (uintptr, uintptr, uintptr) {
	if sshID != "" {
		sum := sha256.Sum256([]byte(sshID))
		return wmMainSSH, uintptr(binary.LittleEndian.Uint32(sum[:4])), uintptr(binary.LittleEndian.Uint32(sum[4:8]))
	}
	if toggle {
		return wmMainToggle, 0, 0
	}
	return wmMainShow, 0, 0
}

func notifyMain(h uintptr, toggle bool, sshID string) bool {
	var pid uint32
	if tid, _ := windows.GetWindowThreadProcessId(windows.HWND(h), &pid); tid == 0 || pid == 0 {
		return true
	}
	p, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err == nil {
		defer windows.CloseHandle(p)
	}
	msg, w, l := mainRequest(toggle, sshID)
	var result uintptr
	ok, _, _ := sendMessageTimeout.Call(h, msg, w, l, 0x0002, 3000, uintptr(unsafe.Pointer(&result)))
	if ok == 0 {
		// Do not create a duplicate on a hung or elevated desktop.
		return mainProcessAlive(p, 0)
	}
	if result == 2 {
		return mainProcessAlive(p, 15000)
	}
	if result == 1 {
		// The initiating process has the shell's foreground right.
		target, _, _ := mainPopup.Call(h)
		if visible, _, _ := mainVisible.Call(target); visible == 0 {
			target = h
		}
		foregroundMain.Call(target)
	}
	return true
}

func mainProcessAlive(p windows.Handle, timeout uint32) bool {
	if p == 0 {
		return true
	}
	state, err := windows.WaitForSingleObject(p, timeout)
	return err != nil || state != windows.WAIT_OBJECT_0
}

func mainShowMode(toggle, visible, minimized, enabled bool) uintptr {
	switch {
	case minimized:
		return 9 // SW_RESTORE
	case toggle && visible && enabled:
		return 0 // SW_HIDE
	default:
		return 5 // SW_SHOW preserves a maximized window
	}
}

func (a *application) recallWindow(h uintptr, msg uint32, w, l uintptr) uintptr {
	if a.hidden || a.hwnd != h || msg != wmMainSSH && (w != 0 || l != 0) {
		return 0
	}
	if a.closing || a.restarting.Load() {
		return 2
	}
	visible, _, _ := mainVisible.Call(h)
	mini, _, _ := mainIconic.Call(h)
	enabled, _, _ := isWindowEnabled.Call(h)
	mode := mainShowMode(msg == wmMainToggle, visible != 0, mini != 0, enabled != 0)
	showWindow.Call(h, mode)
	if mode == 0 {
		if a.access.pending != nil {
			a.access.pending.open = ""
		}
		if a.previewing() || a.webChoice != nil {
			a.webChoice = nil
			a.dismissPreview()
			a.render()
		}
		return 0
	}
	if mini == 0 {
		// SW_RESTORE already invokes the same check through WM_SIZE.
		a.checkAccess()
	}
	if msg == wmMainSSH && enabled != 0 && a.managed() && !a.working && !a.snapshot.Busy && !a.disconnecting {
		for _, service := range a.snapshot.Services {
			_, x, y := mainRequest(false, service.ID)
			if (service.Kind == "ssh" || service.IsWindow()) && x == w && y == l {
				if a.page != "launch" || a.launchService.ID != service.ID {
					a.showAfterCheck(service.ID)
				}
				break
			}
		}
	}
	return 1
}

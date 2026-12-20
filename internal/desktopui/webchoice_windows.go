package desktopui

import (
	"errors"
	"os/exec"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/desktop"
)

const (
	idWebPick = 160 + iota
	idChrome
	idEdge
	idWebCancel
)

// This choice belongs only to the selected listener, never to future clicks
// or to the Windows account's URL associations.
type webChoice struct {
	item         desktop.Service
	profile      string
	pid          uint32
	chrome, edge bool
}

func isOrdinaryWeb(s desktop.Service) bool {
	return ordinaryWebURL(s) != ""
}

func ordinaryWebURL(s desktop.Service) string {
	if s.Protocol != "tcp" || s.Kind != "http" && s.Kind != "https" {
		return ""
	}
	target, _, err := launchTarget(s.Kind, s.LocalAddress, "")
	if err != nil || s.URL != "" && s.URL != target {
		return ""
	}
	return target
}

func (a *application) webChoiceCurrent() bool {
	c := a.webChoice
	item, ok := a.selectedService()
	return c != nil && a.page == "home" && ok && item == c.item && a.startup.pid == c.pid &&
		a.snapshot.Selected == c.profile && a.snapshot.State == desktop.StateConnected &&
		!a.snapshot.Busy && !a.working && !a.closing && !a.disconnecting && a.viewer == nil
}

func (a *application) webButtons() []int {
	c := a.webChoice
	if c == nil {
		return []int{idOpen, idWebPick, idCopy}
	}
	ids := []int{idOpen}
	if c.chrome {
		ids = append(ids, idChrome)
	}
	if c.edge {
		ids = append(ids, idEdge)
	}
	return append(ids, idWebCancel)
}

func (a *application) layoutWebChoices(x, y, width int32) {
	ids := a.webButtons()
	n := int32(len(ids))
	if n == 0 {
		return
	}
	const gap = 8
	buttonWidth := min(int32(122), max(0, width-gap*(n-1))/n)
	first := buttonWidth
	if width >= buttonWidth*n+gap*(n-1) {
		// The primary action names the selected app, so give it the slack.
		first = min(int32(190), max(buttonWidth, width-buttonWidth*(n-1)-gap*(n-1)))
	}
	if ids[0] == idOpen && first < 140 && a.webChoice == nil {
		setText(a.controls[idOpen], "打开应用")
	}
	for i, id := range ids {
		w := buttonWidth
		if i == 0 {
			w = first
		}
		a.position(id, x, y, w, 42)
		x += w + gap
	}
}

func (a *application) renderWebChoices(available bool) {
	if a.webChoice != nil {
		setText(a.controls[idOpen], "系统默认")
		visible(a.controls[idCopy], false)
		enabled(a.controls[idCopy], false)
	}
	for _, id := range a.webButtons() {
		visible(a.controls[id], true)
		enabled(a.controls[id], available)
	}
}

func (a *application) closeWebChoice() {
	if a.webChoice != nil {
		a.webChoice = nil
		a.render()
		a.focus(idWebPick)
	}
}

func (a *application) pickWebBrowser() {
	item, ok := a.selectedService()
	if a.webChoice != nil || !ok || a.page != "home" || !isOrdinaryWeb(item) || a.snapshot.State != desktop.StateConnected ||
		a.snapshot.Busy || a.working || a.closing || a.disconnecting || !a.confirmService(item) {
		return
	}
	c := &webChoice{item: item, profile: a.snapshot.Selected, pid: a.startup.pid,
		chrome: installedBrowser(idChrome) != "", edge: installedBrowser(idEdge) != ""}
	a.setNotice("")
	if !c.chrome && !c.edge {
		// A portable or per-user installation is not a trusted system path.
		// Let Windows handle its own registered URI handlers in that case.
		if !a.hidden && !chooseURLHandler(a.hwnd, item) {
			a.setNotice("无法选择浏览器，请使用默认浏览器或复制地址")
		}
		a.render()
		return
	}
	a.webChoice = c
	a.render()
	a.focus(a.webButtons()[1])
}

func (a *application) openInBrowser(id int) {
	if !a.webChoiceCurrent() || !a.webChoice.offered(id) {
		return
	}
	item := a.webChoice.item
	a.webChoice = nil
	if !a.confirmService(item) {
		return
	}
	cmd, err := browserCommandLine(item, id)
	if !a.hidden && err == nil {
		err = cmd.Start()
		if err == nil {
			_ = cmd.Process.Release()
		}
	}
	if err != nil {
		a.setNotice("浏览器不可用，请使用默认浏览器或复制地址")
	} else {
		a.toast("已交给 " + textOf(a.controls[id], 32) + " 打开")
	}
	a.render()
}

func (c *webChoice) offered(id int) bool {
	return id == idChrome && c.chrome || id == idEdge && c.edge
}

// Resolve only fixed, machine-wide browser installs. Never search PATH, the
// current directory, App Paths, user data folders or a configured executable.
func installedBrowser(id int) string {
	for _, folder := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86} {
		root, err := windows.KnownFolderPath(folder, 0)
		if err != nil || !filepath.IsAbs(root) || len(filepath.VolumeName(root)) != 2 || filepath.Clean(root) != root {
			continue
		}
		var exe string
		switch id {
		case idChrome:
			exe = filepath.Join(root, "Google", "Chrome", "Application", "chrome.exe")
		case idEdge:
			exe = filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe")
		default:
			return ""
		}
		if plainTerminalFile(exe) {
			return exe
		}
	}
	return ""
}

func browserCommandLine(item desktop.Service, id int) (*exec.Cmd, error) {
	target := ordinaryWebURL(item)
	exe := installedBrowser(id)
	if target == "" || exe == "" {
		return nil, errors.New("invalid browser launch")
	}
	cmd := exec.Command(exe, target)
	cmd.Dir = filepath.Dir(exe)
	return cmd, nil
}

// Only reached by an explicit click when neither fixed machine install is
// available. OAIF_FILE_IS_URI | OAIF_HIDE_REGISTRATION | OAIF_EXEC.
func chooseURLHandler(hwnd uintptr, item desktop.Service) bool {
	target := ordinaryWebURL(item)
	if target == "" {
		return false
	}
	info := struct {
		file, class *uint16
		flags       uint32
	}{file: utf(target), flags: 0x80 | 0x20 | 0x04}
	hr, _, _ := shell.NewProc("SHOpenWithDialog").Call(hwnd, uintptr(unsafe.Pointer(&info)))
	return int32(hr) >= 0 || uint32(hr) == 0x800704c7 // user cancelled
}

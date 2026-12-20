package desktopui

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"lazywolf/internal/desktop"
)

func TestWebBrowserChoiceURL(t *testing.T) {
	web := desktop.Service{Kind: "https", Protocol: "tcp", LocalAddress: "127.0.0.1:49765", Name: "--ignored=1"}
	const want = "https://127.0.0.1:49765/"
	if actual := ordinaryWebURL(web); actual != want {
		t.Fatalf("web URL = %q", actual)
	}
	for _, mutate := range []func(*desktop.Service){
		func(s *desktop.Service) { s.Kind = "dashboard" },
		func(s *desktop.Service) { s.Kind = "browser" },
		func(s *desktop.Service) { s.Protocol = "window" },
		func(s *desktop.Service) { s.Kind = "ssh" },
		func(s *desktop.Service) { s.LocalAddress = "127.0.0.1:80 --other" },
		func(s *desktop.Service) { s.LocalAddress = "192.0.2.1:80" },
		func(s *desktop.Service) { s.URL = "file:///elsewhere" },
	} {
		s := web
		mutate(&s)
		if isOrdinaryWeb(s) || ordinaryWebURL(s) != "" {
			t.Fatal("unrelated or malformed target accepted")
		}
	}
	if cmd, err := browserCommandLine(web, idOpen); cmd != nil || err == nil {
		t.Fatal("unlisted browser accepted")
	}
	for _, id := range []int{idChrome, idEdge} {
		file := installedBrowser(id)
		cmd, err := browserCommandLine(web, id)
		if file == "" {
			if cmd != nil || err == nil {
				t.Fatal("unavailable browser accepted")
			}
			continue
		}
		// Inspect the prepared launch without starting a process.
		if err != nil || !filepath.IsAbs(file) || cmd.Path != file || cmd.Dir != filepath.Dir(file) ||
			!slices.Equal(cmd.Args, []string{file, want}) {
			t.Fatal("browser launch is not a single literal URL")
		}
	}
}

func TestHiddenDesktopWebBrowserChoice(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		web := desktop.Service{ID: strings.Repeat("a", 32), Name: "设备管理", Kind: "https", Protocol: "tcp", LocalAddress: "127.0.0.1:49765"}
		board := desktop.Service{ID: strings.Repeat("b", 32), Name: "服务统计", Kind: "dashboard", Protocol: "window"}
		legacy := desktop.Service{ID: strings.Repeat("c", 32), Name: "家里的浏览器", Kind: "browser", Protocol: "window"}
		snap := desktop.Snapshot{Revision: 100, Active: "home", Selected: "home", State: desktop.StateConnected,
			Profiles: []desktop.ProfileSummary{{Name: "home"}}, Services: []desktop.Service{web, board, legacy}}
		a.apply(snap)
		shown := func(id int) bool {
			style, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[id], ^uintptr(15))
			return style&0x10000000 != 0
		}
		if !shown(idWebPick) || !shown(idCopy) || shown(idEdge) || shown(idChrome) || textOf(a.controls[idOpen], 32) != "打开「设备管理」" {
			return errors.New("web actions did not retain the default launch")
		}
		if err := capture(a, "desktop-web-default"); err != nil {
			return err
		}
		a.command(idWebPick, 0)
		if shown(idChrome) != (installedBrowser(idChrome) != "") || shown(idEdge) != (installedBrowser(idEdge) != "") {
			return errors.New("displayed an unavailable browser")
		}
		// Exercise both choices even on a minimal Windows test image. Hidden
		// windows never launch a browser or show a system chooser.
		offerBoth := func() {
			a.webChoice = &webChoice{item: web, profile: snap.Selected, chrome: true, edge: true}
			a.render()
		}
		offerBoth()
		if !shown(idChrome) || !shown(idEdge) || !shown(idWebCancel) || shown(idWebPick) || shown(idCopy) ||
			a.primaryAction(idEdge) != idEdge || textOf(a.controls[idOpen], 32) != "系统默认" {
			return errors.New("web chooser controls")
		}
		if err := capture(a, "desktop-web-choose"); err != nil {
			return err
		}
		a.command(idChrome, 0)
		if a.webChoice != nil || !shown(idWebPick) || !shown(idCopy) || shown(idEdge) {
			return errors.New("browser preference leaked to next launch")
		}
		offerBoth()
		a.command(2, 0)
		if a.webChoice != nil || !shown(idWebPick) || shown(idChrome) {
			return errors.New("escape left the web chooser open")
		}
		for _, idx := range []uintptr{1, 2} {
			sendMessage.Call(a.controls[idServices], 0x186, 0, 0)
			offerBoth()
			sendMessage.Call(a.controls[idServices], 0x186, idx, 0)
			a.command(idServices, 1)
			if a.webChoice != nil || shown(idWebPick) || shown(idChrome) || shown(idEdge) {
				return errors.New("native chooser visible on a window service")
			}
		}
		sendMessage.Call(a.controls[idServices], 0x186, 0, 0)
		offerBoth()
		getRect := user.NewProc("GetWindowRect")
		for _, dpi := range []int32{96, 144, 192} {
			a.dpi = dpi
			a.graphics()
			setWindowPos.Call(a.hwnd, 0, 0, 0, signed(a.s(640)), signed(a.s(480)), 0x16|0x400)
			a.layout()
			var last rect
			for _, id := range a.webButtons() {
				var box rect
				getRect.Call(a.controls[id], uintptr(unsafe.Pointer(&box)))
				if box.right-box.left < a.s(72) || id != idOpen && (box.left <= last.right || box.top != last.top || box.bottom != last.bottom) {
					return errors.New("web browser buttons overlap or are too small")
				}
				last = box
			}
		}
		snap.Services = nil
		a.apply(snap)
		if a.webChoice != nil || shown(idWebPick) || shown(idChrome) || shown(idEdge) {
			return errors.New("web chooser survived revocation")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

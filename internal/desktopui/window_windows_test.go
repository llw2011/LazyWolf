//go:build windows

package desktopui

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/desktop"
)

// This creates a hidden window with synthetic snapshots. No tunnel, browser,
// shell command or existing profile is opened, even when captures are enabled.
func TestHiddenWindowLayoutAndNavigation(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		dc, _, _ := createCompatibleDC.Call(0)
		oldFont, _, _ := selectObject.Call(dc, a.font)
		var face [128]uint16
		gdi.NewProc("GetTextFaceW").Call(dc, uintptr(len(face)), uintptr(unsafe.Pointer(&face[0])))
		selectObject.Call(dc, oldFont)
		deleteDC.Call(dc)
		if actual := windows.UTF16ToString(face[:]); actual != a.fontFace {
			return fmt.Errorf("requested UI font %q was substituted with %q", a.fontFace, actual)
		}
		if a.snapshot.Active != "" || len(a.snapshot.Profiles) != 0 {
			return fmt.Errorf("new client must be idle")
		}
		work, ok := windowWorkArea(a.hwnd)
		if !ok {
			return fmt.Errorf("window work area unavailable")
		}
		var initial rect
		user.NewProc("GetWindowRect").Call(a.hwnd, uintptr(unsafe.Pointer(&initial)))
		if initial.left < work.left || initial.top < work.top || initial.right > work.right || initial.bottom > work.bottom {
			return fmt.Errorf("initial window is outside its work area: %+v %+v", initial, work)
		}
		if err := capture(a, "desktop-empty"); err != nil {
			return err
		}
		a.command(idAdd, 0)
		if a.page != "add" {
			return fmt.Errorf("add navigation")
		}
		setText(a.controls[idCode], "not a connection code")
		if err := capture(a, "desktop-add"); err != nil {
			return err
		}
		a.goHome()
		if textOf(a.controls[idCode], 100) != "" {
			return fmt.Errorf("cancel retains connection code")
		}
		a.apply(desktop.Snapshot{Revision: 100, Selected: "home", Active: "home", State: desktop.StateConnected, Profiles: []desktop.ProfileSummary{{Name: "home", Catalog: true}, {Name: "home-2", Catalog: true}}, Services: []desktop.Service{
			{ID: "web", Name: "Demo App", Kind: "http", Protocol: "tcp", LocalAddress: "127.0.0.1:49201"},
			{ID: "rdp", Name: "工作电脑", Kind: "rdp", Protocol: "tcp", LocalAddress: "127.0.0.1:49202"},
			{ID: "ssh", Name: "文件与终端", Kind: "ssh", Protocol: "tcp", LocalAddress: "127.0.0.1:49203"},
		}})
		if err := capture(a, "desktop-connected"); err != nil {
			return err
		}
		// SSH starts with the system identity. Choosing a file only stores its
		// path for this page; tests never open a picker or launch a terminal.
		sendMessage.Call(a.controls[idServices], 0x186, 2, 0)
		a.command(idOpen, 0)
		if a.page != "launch" || a.customIdentity() || a.identityFile != "" {
			return fmt.Errorf("SSH did not begin with the system identity")
		}
		if enabledNow(a.controls[idLaunch]) {
			return fmt.Errorf("SSH accepted an empty username")
		}
		setText(a.controls[idUsername], "test-user")
		if !enabledNow(a.controls[idLaunch]) {
			return fmt.Errorf("system SSH identity should need only a username")
		}
		if err := capture(a, "desktop-ssh-default"); err != nil {
			return err
		}
		sendMessage.Call(a.controls[idAuth], 0x14e, 1, 0)
		a.command(idAuth, 1)
		if enabledNow(a.controls[idLaunch]) {
			return fmt.Errorf("explicit SSH identity accepted an empty path")
		}
		a.identityFile = `C:\Synthetic Test\id_ed25519`
		setText(a.controls[idIdentity], a.identityFile)
		a.render()
		if !enabledNow(a.controls[idLaunch]) {
			return fmt.Errorf("SSH identity selection did not enable launch")
		}
		if err := capture(a, "desktop-ssh-identity"); err != nil {
			return err
		}
		updated := a.snapshot
		updated.Revision++
		a.apply(updated)
		if textOf(a.controls[idUsername], 64) != "test-user" || a.identityFile != `C:\Synthetic Test\id_ed25519` {
			return fmt.Errorf("a status event discarded SSH input")
		}
		// Exercise the actual client bounds after a work-area clamp instead
		// of assuming every monitor has room for a 660-DIP test canvas.
		for _, compact := range []struct{ dpi, width, height int32 }{{144, 1366, 728}, {192, 1920, 1040}, {96, 800, 480}} {
			a.dpi = compact.dpi
			a.graphics()
			setWindowPos.Call(a.hwnd, 0, 0, 0, signed(compact.width), signed(compact.height), 0x16|0x400)
			a.layout()
			for _, kind := range []string{"ssh", "tcp"} {
				a.launchService.Kind = kind
				a.render()
				var bounds rect
				var origin point
				getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&bounds)))
				user.NewProc("ClientToScreen").Call(a.hwnd, uintptr(unsafe.Pointer(&origin)))
				for _, id := range []int{idUsername, idAuth, idIdentity, idPickIdentity, idLaunch} {
					var control rect
					user.NewProc("GetWindowRect").Call(a.controls[id], uintptr(unsafe.Pointer(&control)))
					if control.top < origin.y || control.bottom > origin.y+bounds.bottom-a.s(44) || control.right > origin.x+bounds.right || control.left < origin.x {
						return fmt.Errorf("SSH control %d is outside %dx%d @ %d DPI: %+v", id, compact.width, compact.height, compact.dpi, control)
					}
				}
			}
		}
		a.launchService.Kind = "ssh"
		if err := capture(a, "desktop-ssh-compact"); err != nil {
			return err
		}
		a.dpi = 96
		a.graphics()
		setWindowPos.Call(a.hwnd, 0, 0, 0, 960, 700, 0x16|0x400)
		a.layout()
		sendMessage.Call(a.controls[idKind], 0x14e, 0, 0)
		a.command(idKind, 1)
		if a.identityFile != "" || a.customIdentity() {
			return fmt.Errorf("switching away from SSH retained an identity")
		}
		sendMessage.Call(a.controls[idKind], 0x14e, 3, 0)
		a.command(idKind, 1)
		if a.customIdentity() {
			return fmt.Errorf("returning to SSH selected a stale identity")
		}
		a.goHome()
		if a.identityFile != "" || textOf(a.controls[idIdentity], 32767) != "" || a.customIdentity() || textOf(a.controls[idUsername], 64) != "" {
			return fmt.Errorf("leaving SSH retained page authentication fields")
		}
		// Disabled state is enforced even for dialog commands, not only clicks.
		a.working = true
		a.render()
		a.command(idOpen, 0)
		if a.page != "home" {
			return fmt.Errorf("busy action opened a service")
		}
		a.working = false
		a.disconnecting = true
		a.render()
		if enabledNow(a.controls[idConnect]) {
			return fmt.Errorf("disconnect allowed a duplicate request")
		}
		a.disconnecting = false
		a.render()
		a.toast("已复制本机服务地址")
		oldTimer := a.toastTimer
		if oldTimer == 0 {
			return fmt.Errorf("success toast did not schedule its expiration")
		}
		a.setNotice("请选择可用的本机私钥文件")
		dispatchWindow(a.hwnd, 0x113, oldTimer, 0)
		if a.notice != "请选择可用的本机私钥文件" {
			return fmt.Errorf("an expired toast cleared a newer error")
		}
		a.toast("设置已保存")
		dispatchWindow(a.hwnd, 0x113, a.toastTimer, 0)
		if a.notice != "" || a.toastTimer != 0 {
			return fmt.Errorf("toast expiration did not stop its timer")
		}
		// Selection follows a stable service ID when a fresh catalog reorders it.
		sendMessage.Call(a.controls[idServices], 0x186, 1, 0)
		next := a.snapshot
		next.Revision++
		next.Services = []desktop.Service{next.Services[1], next.Services[2], next.Services[0]}
		a.apply(next)
		if a.selectedServiceID() != "rdp" {
			return fmt.Errorf("catalog reorder selected another service")
		}
		a.page = "advanced"
		a.render()
		selected := a.snapshot.Selected
		sendMessage.Call(a.controls[idProfiles], 0x186, 1, 0)
		a.command(idProfiles, 1)
		if a.snapshot.Selected != selected || a.working {
			return fmt.Errorf("editing changed the profile destination")
		}
		a.page = "home"
		a.render()
		// Native controls return -1 for no selection; it must not index a slice.
		sendMessage.Call(a.controls[idProfiles], 0x186, ^uintptr(0), 0)
		a.command(idProfiles, 1)
		sendMessage.Call(a.controls[idKind], 0x14e, ^uintptr(0), 0)
		if a.launchKind() != "" {
			return fmt.Errorf("missing launch mode")
		}
		getRect := user.NewProc("GetWindowRect")
		for _, dpi := range []int32{96, 144, 192} {
			a.dpi = dpi
			a.graphics()
			// Exercise synthetic DPI layouts at a fixed logical size, even
			// when that hidden canvas is larger than the physical monitor.
			// Initial fitting and work-area minima are checked separately.
			setWindowPos.Call(a.hwnd, 0, 0, 0, signed(a.s(900)), signed(a.s(660)), 0x16|0x400) // SWP_NOSENDCHANGING
			a.layout()
			var list, actions rect
			getRect.Call(a.controls[idServices], uintptr(unsafe.Pointer(&list)))
			getRect.Call(a.controls[idOpen], uintptr(unsafe.Pointer(&actions)))
			if list.bottom > actions.top || list.right-list.left < a.s(400) || list.bottom-list.top < a.s(160) {
				return fmt.Errorf("service layout overlaps at %d DPI: %+v %+v", dpi, list, actions)
			}
		}
		if err := capture(a, "desktop-connected-200"); err != nil {
			return err
		}
		a.apply(desktop.Snapshot{Revision: a.snapshot.Revision + 1, Selected: "home", State: desktop.StateIdle, Profiles: []desktop.ProfileSummary{{Name: "home", Catalog: true}}})
		if len(a.snapshot.Services) != 0 {
			return fmt.Errorf("disconnected service actions retained")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func enabledNow(h uintptr) bool {
	v, _, _ := isWindowEnabled.Call(h)
	return v != 0
}

func TestHiddenHomeFitsCompactWorkAreas(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		getRect := user.NewProc("GetWindowRect")
		controlRect := func(id int) rect {
			var r rect
			getRect.Call(a.controls[id], uintptr(unsafe.Pointer(&r)))
			return r
		}
		for index, size := range []struct{ dpi, width, height int32 }{
			{96, 800, 480}, {120, 800, 480}, {144, 1366, 728},
			{192, 1280, 720}, {192, 1920, 1040},
		} {
			a.dpi = size.dpi
			a.graphics()
			setWindowPos.Call(a.hwnd, 0, 0, 0, signed(size.width), signed(size.height), 0x16|0x400)
			a.apply(desktop.Snapshot{Revision: uint64(200 + index*2), Selected: "home", Active: "home", State: desktop.StateConnected,
				Profiles: []desktop.ProfileSummary{{Name: "home", Catalog: true}, {Name: "home-2", Catalog: true}},
				Services: []desktop.Service{{ID: "web", Name: "家庭网页", Kind: "http", Protocol: "tcp", LocalAddress: "127.0.0.1:49201"}},
			})
			var bounds rect
			var origin point
			getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&bounds)))
			user.NewProc("ClientToScreen").Call(a.hwnd, uintptr(unsafe.Pointer(&origin)))
			checkControls := func(ids []int) error {
				for _, id := range ids {
					r := controlRect(id)
					if r.left < origin.x || r.right > origin.x+bounds.right || r.top < origin.y || r.bottom > origin.y+bounds.bottom-a.s(12) {
						return fmt.Errorf("control %d outside compact home %dx%d @ %d DPI: %+v", id, size.width, size.height, size.dpi, r)
					}
					if r.right-r.left < a.s(72) || r.bottom-r.top < a.s(30) {
						return fmt.Errorf("control %d too small to operate at %d DPI: %+v", id, size.dpi, r)
					}
				}
				return nil
			}
			if err := checkControls([]int{idConnect, idAdvanced, idRemove, idOpen, idCopy, idRefresh, idPhonePrivacy, idAdd, idImport}); err != nil {
				return err
			}
			list, actions := controlRect(idServices), controlRect(idOpen)
			rowHeight, _, _ := sendMessage.Call(a.controls[idServices], 0x1a1, 0, 0)
			if list.bottom+a.s(8) > actions.top || list.bottom-list.top < int32(rowHeight) {
				return fmt.Errorf("service list hides a row or overlaps actions at %d DPI: %+v %+v row=%d", size.dpi, list, actions, rowHeight)
			}
			if actions.bottom+a.s(4) > origin.y+bounds.bottom-a.s(42) {
				return fmt.Errorf("service actions overlap status/toast at %d DPI: %+v", size.dpi, actions)
			}
			profiles, phone := controlRect(idProfiles), controlRect(idPhonePrivacy)
			profileRow, _, _ := sendMessage.Call(a.controls[idProfiles], 0x1a1, 0, 0)
			if profiles.bottom+a.s(8) > phone.top || profiles.bottom-profiles.top < int32(profileRow) {
				return fmt.Errorf("connection list overlaps navigation at %d DPI: %+v %+v", size.dpi, profiles, phone)
			}
			if !enabledNow(a.controls[idOpen]) || a.primaryAction(idServices) != idOpen {
				return fmt.Errorf("compact layout lost mouse/keyboard service action")
			}
			if size.dpi == 192 && size.height == 720 {
				a.toast("已复制本机服务地址")
				if err := capture(a, "desktop-home-compact-200"); err != nil {
					return err
				}
				a.setNotice("")
			}
			a.apply(desktop.Snapshot{Revision: uint64(201 + index*2), State: desktop.StateIdle})
			if err := checkControls([]int{idAdd, idImport, idPhonePrivacy}); err != nil {
				return err
			}
			add, importAt := controlRect(idAdd), controlRect(idImport)
			if add.right+a.s(8) > importAt.left || !enabledNow(a.controls[idAdd]) || a.primaryAction(0) != idAdd {
				return fmt.Errorf("compact first-connection actions are not usable at %d DPI", size.dpi)
			}
			if size.dpi == 192 && size.height == 720 {
				if err := capture(a, "desktop-empty-compact-200"); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnterUsesCurrentServiceAndPageAction(t *testing.T) {
	a := application{page: "home", snapshot: desktop.Snapshot{Selected: "home"}}
	for _, tc := range []struct {
		page        string
		focus, want int
	}{
		{"home", idProfiles, idConnect}, {"home", idServices, idOpen}, {"home", idCopy, idCopy},
		{"add", idCode, idSubmit}, {"add", idBack, idBack}, {"advanced", idForwards, idSave},
		{"launch", idUsername, idLaunch}, {"launch", idPickIdentity, idPickIdentity},
	} {
		a.page = tc.page
		if got := a.primaryAction(tc.focus); got != tc.want {
			t.Fatalf("%s Enter from %d = %d, want %d", tc.page, tc.focus, got, tc.want)
		}
	}
	a.page = "home"
	a.snapshot.Selected = ""
	if a.primaryAction(0) != idAdd {
		t.Fatal("empty client Enter should add a connection")
	}
	if a.primaryAction(idImport) != idImport {
		t.Fatal("empty client Enter over import should preserve that action")
	}
}

type bitmapInfo struct {
	size                   uint32
	width, height          int32
	planes, bitCount       uint16
	compression, sizeImage uint32
	xPels, yPels           int32
	used, important        uint32
}

func capture(a *application, name string) error {
	dir := os.Getenv("LAZYWOLF_UI_CAPTURE_DIR")
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	var bounds rect
	getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&bounds)))
	w, h := int(bounds.right), int(bounds.bottom)
	dc, _, _ := gdi.NewProc("CreateCompatibleDC").Call(0)
	if dc == 0 {
		return fmt.Errorf("capture DC")
	}
	defer gdi.NewProc("DeleteDC").Call(dc)
	info := bitmapInfo{size: 40, width: int32(w), height: -int32(h), planes: 1, bitCount: 32}
	var pixels unsafe.Pointer
	bitmap, _, _ := gdi.NewProc("CreateDIBSection").Call(dc, uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bitmap == 0 {
		return fmt.Errorf("capture bitmap")
	}
	defer deleteObject.Call(bitmap)
	previous, _, _ := selectObject.Call(dc, bitmap)
	defer selectObject.Call(dc, previous)
	// Render the real native controls into a client-coordinate canvas. A hidden
	// top-level PrintWindow cannot reliably capture DWM's backing surface.
	a.paintContents(dc)
	var origin point
	user.NewProc("ClientToScreen").Call(a.hwnd, uintptr(unsafe.Pointer(&origin)))
	for _, child := range a.controls {
		style, _, _ := user.NewProc("GetWindowLongW").Call(child, ^uintptr(15))
		if style&0x10000000 == 0 {
			continue
		}
		var r rect
		user.NewProc("GetWindowRect").Call(child, uintptr(unsafe.Pointer(&r)))
		var old point
		saved, _, _ := gdi.NewProc("SaveDC").Call(dc)
		gdi.NewProc("IntersectClipRect").Call(dc, signed(r.left-origin.x), signed(r.top-origin.y), signed(r.right-origin.x), signed(r.bottom-origin.y))
		gdi.NewProc("SetViewportOrgEx").Call(dc, signed(r.left-origin.x), signed(r.top-origin.y), uintptr(unsafe.Pointer(&old)))
		sendMessage.Call(child, 0x317, dc, 0x2|0x4|0x8|0x10)
		gdi.NewProc("RestoreDC").Call(dc, saved)
	}
	gdi.NewProc("GdiFlush").Call()
	source := unsafe.Slice((*byte)(pixels), w*h*4)
	out := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < len(source); i += 4 {
		out.Pix[i] = source[i+2]
		out.Pix[i+1] = source[i+1]
		out.Pix[i+2] = source[i]
		out.Pix[i+3] = 255
	}
	f, err := os.Create(filepath.Join(dir, name+".png"))
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, out)
}

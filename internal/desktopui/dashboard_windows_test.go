package desktopui

import (
	"bytes"
	"context"
	"errors"
	"image"
	imgcolor "image/color"
	"image/draw"
	"image/png"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/client"
	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
)

// A synthetic chart exercises scaling without connecting to any home device.
func chartFrame(size devicecatalog.WindowSize, blue uint8) ([]byte, error) {
	im := image.NewRGBA(image.Rect(0, 0, size.Width, size.Height))
	ink := imgcolor.RGBA{R: 16, G: 30, B: blue, A: 255}
	draw.Draw(im, im.Bounds(), image.NewUniform(ink), image.Point{}, draw.Src)
	for i := range 32 {
		x, w := size.Width*(i+2)/36, size.Width/48
		h := size.Height * (20 + (13*i+int(blue))%53) / 100
		y := size.Height * 7 / 8
		bar := image.Rect(x, y-h, x+w, y)
		draw.Draw(im, bar, image.NewUniform(imgcolor.RGBA{R: 85, G: 201, B: 183, A: 255}), image.Point{}, draw.Src)
	}
	var b bytes.Buffer
	err := png.Encode(&b, im)
	return b.Bytes(), err
}

func TestHiddenDesktopDashboard(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		board := desktop.Service{ID: strings.Repeat("b", 32), Name: "服务统计", Kind: "dashboard", Protocol: "window"}
		web := desktop.Service{ID: strings.Repeat("a", 32), Name: "设备管理", Kind: "http", Protocol: "tcp", LocalAddress: "127.0.0.1:49401"}
		snap := desktop.Snapshot{Revision: 100, Active: "home", Selected: "home", State: desktop.StateConnected,
			Profiles: []desktop.ProfileSummary{{Name: "home"}}, Services: []desktop.Service{board, web}}
		a.apply(snap)
		shown := func(id int) bool {
			style, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[id], ^uintptr(15))
			return style&0x10000000 != 0
		}
		if a.viewer != nil || !shown(idDashboardPreview) || shown(idCopy) || textOf(a.controls[idOpen], 32) != "打开「服务统计」" ||
			!strings.Contains(serviceHint(web, nil), "默认浏览器") {
			return errors.New("dashboard entry started without demand or lost its type")
		}
		stream := &testBrowserStream{make(chan []byte, 4), make(chan []byte, 4), make(chan struct{})}
		a.startWindowView(board, true, func(context.Context, devicecatalog.WindowSize) (client.WindowStream, error) { return stream, nil })
		v := a.viewer
		if !a.previewing() || a.page != "home" || !shown(idServices) || !shown(idOpen) || textOf(a.controls[idDashboardPreview], 32) != "收起预览" {
			return errors.New("preview should stay in the list")
		}
		frame, err := chartFrame(v.size, 42)
		if err != nil {
			return err
		}
		stream.frames <- frame
		if !awaitBrowser(a, v, func() bool { return v.stream != nil && len(v.pixels) > 0 && v.pixels[0] == 42 }) {
			return errors.New("missing preview frame")
		}
		if err := capture(a, "desktop-dashboard-preview"); err != nil {
			return err
		}
		if a.sendBrowser(devicecatalog.WindowInput{Kind: "scroll", Delta: 120}) {
			return errors.New("preview should not consume list gestures")
		}
		area := a.previewArea()
		x, y := (area.left+area.right)/2, (area.top+area.bottom)/2
		if !a.browserPointer(uintptr(x)|uintptr(y)<<16, 0) || a.viewer != v || v.preview || a.page != "browser" || v.stream != stream ||
			shown(idBrowserText) || shown(idBrowserDelete) || shown(idBrowserInsert) || shown(idDashboardPreview) || !shown(idBack) {
			return errors.New("expansion lost stream or enabled an editor")
		}
		if err := capture(a, "desktop-dashboard-view"); err != nil {
			return err
		}
		for _, in := range []devicecatalog.WindowInput{{Kind: "tap"}, {Kind: "text", Text: "禁止输入"}, {Kind: "backspace"}} {
			if a.sendBrowser(in) {
				return errors.New("dashboard sent interactive input")
			}
		}
		if !a.sendBrowser(devicecatalog.WindowInput{Kind: "scroll", Delta: 80}) {
			return errors.New("dashboard cannot scroll")
		}
		select {
		case data := <-stream.inputs:
			if in, err := devicecatalog.DecodeWindowInput(data, v.size); err != nil || in.Kind != "scroll" {
				return errors.New("wrong input")
			}
		case <-time.After(time.Second):
			return errors.New("scroll not sent")
		}
		live, err := chartFrame(v.size, 68)
		if err != nil {
			return err
		}
		stream.frames <- append([]byte{devicecatalog.WindowUpdate}, live...)
		if !awaitBrowser(a, v, func() bool { return v.pixels[0] == 68 }) || v.wait == nil {
			return errors.New("live chart missed or acknowledged scroll")
		}
		stream.frames <- live
		if !awaitBrowser(a, v, func() bool { return v.wait == nil }) {
			return errors.New("no scroll ack")
		}
		a.command(idBack, 0)
		if a.viewer != nil || v.pixels != nil || v.ctx.Err() == nil {
			return errors.New("dashboard retained on back")
		}
		for _, action := range []string{"collapse", "switch", "escape", "navigate", "revoke"} {
			a.apply(snap)
			sendMessage.Call(a.controls[idServices], 0x186, 0, 0)
			a.render()
			s := &testBrowserStream{make(chan []byte, 1), make(chan []byte, 1), make(chan struct{})}
			a.startWindowView(board, true, func(context.Context, devicecatalog.WindowSize) (client.WindowStream, error) { return s, nil })
			v = a.viewer
			s.frames <- frame
			if !awaitBrowser(a, v, func() bool { return v.stream != nil }) {
				return errors.New("no preview for " + action)
			}
			switch action {
			case "collapse":
				a.command(idDashboardPreview, 0)
			case "switch":
				sendMessage.Call(a.controls[idServices], 0x186, 1, 0)
				a.command(idServices, 1)
				if shown(idDashboardPreview) || !shown(idCopy) || textOf(a.controls[idOpen], 32) != "打开「设备管理」" {
					return errors.New("wrong controls after switch")
				}
			case "escape":
				a.command(2, 0)
			case "navigate":
				a.showSettings()
			case "revoke":
				snap.Services = []desktop.Service{web}
				a.apply(snap)
			}
			if a.viewer != nil || v.ctx.Err() == nil || v.stream != nil || v.pixels != nil || v.dc != 0 {
				return errors.New("preview retained after " + action)
			}
			select {
			case <-s.closed:
			case <-time.After(time.Second):
				return errors.New("stream retained after " + action)
			}
			if action == "navigate" {
				if a.page != "settings" {
					return errors.New("preview hijacked navigation")
				}
				a.goHome()
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

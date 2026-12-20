package desktopui

import (
	"bytes"
	"image"
	"image/draw"
	"image/png"
	"math"
	"unsafe"

	"lazywolf/internal/devicecatalog"
)

func (a *application) browserArea() rect {
	bottom := int32(64)
	if a.viewer != nil && a.viewer.service.Kind == "dashboard" {
		bottom = 16
	}
	return rect{a.s(16), a.s(56), a.s(a.width - 16), a.s(a.height - bottom)}
}

func (a *application) previewArea() rect {
	g := a.homeLayout()
	right := a.width - 36
	return rect{a.s(right - g.previewWidth), a.s(g.list + 3), a.s(right), a.s(g.list + g.listHeight - 3)}
}

func browserSize(area rect) devicecatalog.WindowSize {
	w, h := float64(max(240, area.right-area.left)), float64(max(240, area.bottom-area.top))
	scale := min(1, 1920/max(w, h), math.Sqrt(1920*1080/(w*h)))
	return devicecatalog.WindowSize{Width: max(240, int(w*scale)), Height: max(240, int(h*scale))}
}

// Size is negotiated once. Resizing the window must not reload the remote
// page or lose a form. Painting and input share the same letterboxed bounds.
func browserBounds(area rect, size devicecatalog.WindowSize) rect {
	w, h := area.right-area.left, area.bottom-area.top
	if w <= 0 || h <= 0 || !size.Valid() {
		return rect{}
	}
	sw, sh := int32(size.Width), int32(size.Height)
	dw, dh := min(w, h*sw/sh), min(h, w*sh/sw)
	x, y := area.left+(w-dw)/2, area.top+(h-dh)/2
	return rect{x, y, x + dw, y + dh}
}

func browserGesture(area rect, size devicecatalog.WindowSize, p point, delta int) (devicecatalog.WindowInput, bool) {
	b := browserBounds(area, size)
	if p.x < b.left || p.x >= b.right || p.y < b.top || p.y >= b.bottom {
		return devicecatalog.WindowInput{}, false
	}
	in := devicecatalog.WindowInput{
		Kind: "tap",
		X:    int(p.x-b.left) * size.Width / int(b.right-b.left),
		Y:    int(p.y-b.top) * size.Height / int(b.bottom-b.top),
	}
	if delta != 0 {
		in.Kind, in.Delta = "scroll", max(-1920, min(1920, delta))
	}
	return in, in.Valid(size)
}

func decodeBrowserFrame(data []byte, size devicecatalog.WindowSize) ([]byte, bool, error) {
	if len(data) == 0 || len(data) > devicecatalog.WindowImageMax || !size.Valid() {
		return nil, false, devicecatalog.ErrReply
	}
	update := data[0] == devicecatalog.WindowUpdate
	if update {
		data = data[1:]
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width != size.Width || cfg.Height != size.Height {
		return nil, false, devicecatalog.ErrReply
	}
	r := bytes.NewReader(data)
	frame, err := png.Decode(r)
	if err != nil || r.Len() != 0 {
		return nil, false, devicecatalog.ErrReply
	}
	// Convert to top-down BGRA for a single GDI blit. Opaque PNGs are
	// usually decoded to RGBA already, so reuse their pixel buffer.
	rgba, ok := frame.(*image.RGBA)
	if !ok {
		rgba = image.NewRGBA(frame.Bounds())
		draw.Draw(rgba, rgba.Bounds(), frame, image.Point{}, draw.Src)
	}
	buf := rgba.Pix
	for i := 0; i < len(buf); i += 4 {
		buf[i], buf[i+2] = buf[i+2], buf[i]
	}
	return buf, update, nil
}

var (
	createBrowserDIB = gdi.NewProc("CreateDIBSection")
	stretchBrowser   = gdi.NewProc("StretchBlt")
	flushBrowser     = gdi.NewProc("GdiFlush")
	setStretchMode   = gdi.NewProc("SetStretchBltMode")
	setBrushOrigin   = gdi.NewProc("SetBrushOrgEx")
	excludeClipRect  = gdi.NewProc("ExcludeClipRect")
)

type browserBitmapHeader struct {
	size          uint32
	width, height int32
	planes, bits  uint16
	unused        [6]uint32 // BI_RGB, no palette
}

// The backing bitmap is owned exclusively by the UI thread for the lifespan
// of one viewer. Workers never receive a pointer to a GDI allocation.
type browserSurface struct {
	dc, bitmap, previous uintptr
	pixels               []byte
}

func (s *browserSurface) release() {
	if len(s.pixels) != 0 {
		flushBrowser.Call()
		clear(s.pixels)
	}
	if s.dc != 0 {
		if s.previous != 0 {
			selectObject.Call(s.dc, s.previous)
		}
		deleteDC.Call(s.dc)
	}
	if s.bitmap != 0 {
		deleteObject.Call(s.bitmap)
	}
	*s = browserSurface{}
}

func (s *browserSurface) update(size devicecatalog.WindowSize, frame []byte) bool {
	if !size.Valid() || len(frame) != size.Width*size.Height*4 {
		return false
	}
	if s.dc == 0 {
		s.dc, _, _ = createCompatibleDC.Call(0)
		if s.dc == 0 {
			return false
		}
		info := browserBitmapHeader{width: int32(size.Width), height: -int32(size.Height), planes: 1, bits: 32}
		info.size = uint32(unsafe.Sizeof(info))
		var p unsafe.Pointer
		s.bitmap, _, _ = createBrowserDIB.Call(s.dc, uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&p)), 0, 0)
		if s.bitmap == 0 || p == nil {
			s.release()
			return false
		}
		s.previous, _, _ = selectObject.Call(s.dc, s.bitmap)
		if s.previous == 0 {
			s.release()
			return false
		}
		s.pixels = unsafe.Slice((*byte)(p), len(frame))
	}
	flushBrowser.Call()
	copy(s.pixels, frame)
	return true
}

func (v *browserView) paintFrame(dc uintptr, b rect) {
	w, h := b.right-b.left, b.bottom-b.top
	if len(v.pixels) != 0 && w > 0 && h > 0 {
		setStretchMode.Call(dc, 4) // HALFTONE
		setBrushOrigin.Call(dc, 0, 0, 0)
		ok, _, _ := stretchBrowser.Call(dc, signed(b.left), signed(b.top), signed(w), signed(h),
			v.dc, 0, 0, uintptr(v.size.Width), uintptr(v.size.Height), 0x00cc0020)
		if ok != 0 {
			// Avoid a blank flash between consecutive frames.
			excludeClipRect.Call(dc, signed(b.left), signed(b.top), signed(b.right), signed(b.bottom))
		}
	}
}

func (a *application) paintPreview(dc uintptr) {
	box := a.previewArea()
	pad := a.s(8)
	if box.right-box.left <= 2*pad || box.bottom-box.top <= 2*pad {
		return
	}
	canvas := box
	canvas.left, canvas.top = box.left+pad, box.top+pad
	canvas.right, canvas.bottom = box.right-pad, box.bottom-pad
	a.viewer.paintFrame(dc, browserBounds(canvas, a.viewer.size))
	// Fill only outside the pixels already blitted. The home page will paint
	// around this card, even when the dashboard changes more than once.
	fillRect.Call(dc, uintptr(unsafe.Pointer(&box)), a.kumo.canvas)
	ringedBox(dc, box, a.kumo.line, a.kumo.base, a.s(10))
	if a.viewer.stream == nil {
		paintText(dc, "加载预览…", canvas, a.smallFont, a.kumo.textSubtle, 0x25)
	}
	excludeClipRect.Call(dc, signed(box.left), signed(box.top), signed(box.right), signed(box.bottom))
}

func (a *application) paintBrowser(dc uintptr) {
	v := a.viewer
	var canvas rect
	getClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&canvas)))
	b := browserBounds(a.browserArea(), v.size)
	v.paintFrame(dc, b)
	fillRect.Call(dc, uintptr(unsafe.Pointer(&canvas)), a.kumo.canvas)
	title := "家里的浏览器"
	if v.service.Kind == "dashboard" {
		title = "看板"
	}
	if v.failed() {
		paintText(dc, title, rect{a.s(112), a.s(12), a.s(a.width - 16), a.s(44)}, a.strongFont, a.kumo.textStrong, 0x8024)
		y := a.height / 2
		heading, detail := a.browserFeedback()
		paintText(dc, heading, rect{a.s(16), a.s(y - 78), a.s(a.width - 16), a.s(y - 40)}, a.titleFont, a.kumo.textStrong, 0x25)
		paintText(dc, detail, rect{a.s(24), a.s(y - 30), a.s(a.width - 24), a.s(y + 24)}, a.font, a.kumo.textWarning, 0x11)
		return
	}
	if name := v.service.Name; name != "" && name != title {
		title += " · " + name
	}
	paintText(dc, title, rect{a.s(112), a.s(12), a.s(a.width - 240), a.s(44)}, a.strongFont, a.kumo.textStrong, 0x8024)
	status, ink := "", a.kumo.textSubtle
	switch in := a.browserText(); {
	case v.stream == nil:
		paintText(dc, "正在打开…", b, a.font, a.kumo.textSubtle, 0x25)
	case v.service.Kind == "dashboard":
		status = "只读 · 可滚动"
	case in.Text != "" && !in.Valid(v.size):
		status, ink = "请填入 256 字以内的单行文字", a.kumo.textWarning
	case v.wait != nil:
		status = "正在处理…"
	}
	paintText(dc, status, rect{a.s(a.width - 236), a.s(12), a.s(a.width - 16), a.s(44)}, a.smallFont, ink, 0x8026)
	if v.service.Kind == "dashboard" {
		return
	}
	box := rect{a.s(16), a.s(a.height - 51), a.s(a.width - 190), a.s(a.height - 13)}
	ring := a.kumo.line
	if focus, _, _ := getFocus.Call(); focus == a.controls[idBrowserText] {
		ring = a.kumo.focusRing
	}
	ringedBox(dc, box, ring, a.kumo.control, a.s(8))
}

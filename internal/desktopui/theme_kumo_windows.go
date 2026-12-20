//go:build windows

package desktopui

import (
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	ellipseGDI       = gdi.NewProc("Ellipse")
	dwmapi           = windows.NewLazySystemDLL("dwmapi.dll")
	uxtheme          = windows.NewLazySystemDLL("uxtheme.dll")
	dwmSetWindowAttr = dwmapi.NewProc("DwmSetWindowAttribute")
	setWindowTheme   = uxtheme.NewProc("SetWindowTheme")
)

type kumoButtonVariant uint8

const (
	kumoBtnSecondary kumoButtonVariant = iota
	kumoBtnPrimary
	kumoBtnSecondaryDestructive
	kumoBtnNav
	kumoBtnNavActive
)

// kumoPalette mirrors @cloudflare/kumo's semantic tokens (theme-kumo.css)
// in sRGB COLORREFs and pre-allocated GDI solid brushes.
type kumoPalette struct {
	// COLORREF values for SetTextColor / SetBkColor
	canvasColor, elevatedColor, recessedColor, baseColor, controlColor, tintColor uintptr
	textStrong, textDefault, textSubtle, textInactive                             uintptr
	textBrand, textLink, textSuccess, textWarning, textDanger                     uintptr

	// Solid brushes for GDI fills and 1px rings
	canvas, elevated, recessed, base, control, tint, fill uintptr
	line, hairline, focusRing                             uintptr
	brand, brandHover, brandTop, brandRing, brandAccent   uintptr
	brandTint, successTint, warningTint, dangerTint       uintptr
	dotSuccess, dotWarning, dotDanger, dotNeutral         uintptr
}

func systemPrefersDark() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetIntegerValue("AppsUseLightTheme")
	return err == nil && val == 0
}

func applyImmersiveDarkTitlebar(hwnd uintptr, dark bool) {
	if hwnd == 0 || dwmSetWindowAttr.Find() != nil {
		return
	}
	flag := int32(0)
	if dark {
		flag = 1
	}
	// 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 20H1+ / Win11), fallback 19 for older Win10.
	r, _, _ := dwmSetWindowAttr.Call(hwnd, 20, uintptr(unsafe.Pointer(&flag)), unsafe.Sizeof(flag))
	if r != 0 {
		dwmSetWindowAttr.Call(hwnd, 19, uintptr(unsafe.Pointer(&flag)), unsafe.Sizeof(flag))
	}
}

func applyExplorerScrollTheme(hwnd uintptr, dark bool) {
	if hwnd == 0 || setWindowTheme.Find() != nil {
		return
	}
	theme := "Explorer"
	if dark {
		theme = "DarkMode_Explorer"
	}
	setWindowTheme.Call(hwnd, uintptr(unsafe.Pointer(utf(theme))), 0)
}

func buildKumoPalette(dark bool) kumoPalette {
	brush := func(c uintptr) uintptr {
		h, _, _ := createBrush.Call(c)
		return h
	}
	if dark {
		p := kumoPalette{
			canvasColor:   color(10, 10, 11), // --color-kumo-canvas (neutral-1000)
			elevatedColor: color(17, 17, 19), // --color-kumo-elevated (neutral-975)
			recessedColor: color(22, 22, 25), // --color-kumo-recessed (neutral-950)
			baseColor:     color(28, 28, 31), // --color-kumo-base (neutral-925)
			controlColor:  color(24, 24, 27), // --color-kumo-control (neutral-900)
			tintColor:     color(39, 39, 42), // --color-kumo-tint (neutral-800)
			textStrong:    color(250, 250, 250),
			textDefault:   color(244, 244, 245),
			textSubtle:    color(161, 161, 170),
			textInactive:  color(82, 82, 91),
			textBrand:     color(246, 130, 31), // #f6821f Kumo brand mark
			textLink:      color(96, 165, 250),
			textSuccess:   color(167, 243, 208),
			textWarning:   color(253, 186, 116),
			textDanger:    color(248, 113, 113),
		}
		p.canvas = brush(p.canvasColor)
		p.elevated = brush(p.elevatedColor)
		p.recessed = brush(p.recessedColor)
		p.base = brush(p.baseColor)
		p.control = brush(p.controlColor)
		p.tint = brush(p.tintColor)
		p.fill = brush(color(39, 39, 42))
		p.line = brush(color(54, 54, 60))     // --color-kumo-line (neutral-750)
		p.hairline = brush(color(39, 39, 42)) // --color-kumo-hairline (neutral-800)
		p.focusRing = brush(color(59, 130, 246))
		p.brand = brush(color(37, 99, 235)) // --color-kumo-brand
		p.brandHover = brush(color(29, 78, 216))
		p.brandTop = brush(color(82, 136, 246)) // 1px top inner highlight
		p.brandRing = brush(color(29, 78, 216))
		p.brandAccent = brush(color(246, 130, 31))
		p.brandTint = brush(color(23, 37, 84))
		p.successTint = brush(color(13, 46, 36))
		p.warningTint = brush(color(51, 34, 14))
		p.dangerTint = brush(color(54, 20, 22))
		p.dotSuccess = brush(color(52, 211, 153))
		p.dotWarning = brush(color(251, 191, 36))
		p.dotDanger = brush(color(239, 68, 68))
		p.dotNeutral = brush(color(113, 113, 122))
		return p
	}

	p := kumoPalette{
		canvasColor:   color(250, 250, 250), // --color-kumo-canvas (neutral-25)
		elevatedColor: color(246, 246, 247), // --color-kumo-elevated (neutral-75)
		recessedColor: color(241, 241, 243), // --color-kumo-recessed (neutral-125)
		baseColor:     color(255, 255, 255), // --color-kumo-base (#fff)
		controlColor:  color(255, 255, 255), // --color-kumo-control (#fff)
		tintColor:     color(244, 244, 245), // --color-kumo-tint (neutral-100)
		textStrong:    color(10, 10, 11),
		textDefault:   color(24, 24, 27),
		textSubtle:    color(99, 99, 107),
		textInactive:  color(161, 161, 170),
		textBrand:     color(246, 130, 31), // #f6821f Kumo brand mark
		textLink:      color(30, 64, 175),
		textSuccess:   color(6, 95, 70),
		textWarning:   color(154, 52, 18),
		textDanger:    color(185, 28, 28),
	}
	p.canvas = brush(p.canvasColor)
	p.elevated = brush(p.elevatedColor)
	p.recessed = brush(p.recessedColor)
	p.base = brush(p.baseColor)
	p.control = brush(p.controlColor)
	p.tint = brush(p.tintColor)
	p.fill = brush(color(228, 228, 231))     // --color-kumo-fill (neutral-200)
	p.line = brush(color(224, 224, 228))     // --color-kumo-line
	p.hairline = brush(color(235, 235, 238)) // --color-kumo-hairline (neutral-150)
	p.focusRing = brush(color(29, 99, 240))
	p.brand = brush(color(29, 99, 240))        // --color-kumo-brand oklch(0.5772 0.2324 260)
	p.brandHover = brush(color(29, 78, 216))   // --color-kumo-brand-hover
	p.brandTop = brush(color(74, 133, 246))    // --kumo-button-emphasis-bg top sheen
	p.brandRing = brush(color(21, 76, 198))    // --kumo-button-emphasis-ring
	p.brandAccent = brush(color(246, 130, 31)) // #f6821f
	p.brandTint = brush(color(239, 246, 255))  // --color-kumo-info-tint
	p.successTint = brush(color(236, 253, 245))
	p.warningTint = brush(color(255, 251, 235))
	p.dangerTint = brush(color(254, 242, 242))
	p.dotSuccess = brush(color(5, 150, 105))
	p.dotWarning = brush(color(234, 138, 12))
	p.dotDanger = brush(color(220, 38, 38))
	p.dotNeutral = brush(color(113, 113, 122))
	return p
}

func (p *kumoPalette) release() {
	for _, h := range []uintptr{
		p.canvas, p.elevated, p.recessed, p.base, p.control, p.tint, p.fill,
		p.line, p.hairline, p.focusRing,
		p.brand, p.brandHover, p.brandTop, p.brandRing, p.brandAccent,
		p.brandTint, p.successTint, p.warningTint, p.dangerTint,
		p.dotSuccess, p.dotWarning, p.dotDanger, p.dotNeutral,
	} {
		if h != 0 {
			deleteObject.Call(h)
		}
	}
	*p = kumoPalette{}
}

// ringedBox paints a 1px ring around a rounded surface (Kumo `rounded-lg ring`).
func ringedBox(dc uintptr, box rect, ringBrush, fillBrush uintptr, radius int32) {
	if ringBrush != 0 {
		rounded(dc, box, ringBrush, radius)
		box.left++
		box.top++
		box.right--
		box.bottom--
	}
	if fillBrush != 0 && box.right > box.left && box.bottom > box.top {
		rounded(dc, box, fillBrush, radius)
	}
}

// paintCard paints a standard content card: 1px hairline ring on the base surface.
func (a *application) paintCard(dc uintptr, x, y, w, h int32) {
	ringedBox(dc, rect{a.s(x), a.s(y), a.s(x + w), a.s(y + h)}, a.kumo.hairline, a.kumo.base, a.s(12))
}

// paintLayerCard renders Kumo's compound <LayerCard>:
// an `elevated` outer shell with 1px `hairline` ring + `LayerCard.Secondary` header
// capping a raised `base` `LayerCard.Primary` surface with 1px `fill` ring.
func (a *application) paintLayerCard(dc uintptr, x, y, w, h, headerH int32, headerText string) {
	outer := rect{a.s(x), a.s(y), a.s(x + w), a.s(y + h)}
	r := a.s(10)
	ringedBox(dc, outer, a.kumo.hairline, a.kumo.elevated, r)
	if headerH > 0 && headerText != "" {
		hdr := rect{a.s(x + 16), a.s(y), a.s(x + w - 16), a.s(y + headerH)}
		paintText(dc, headerText, hdr, a.smallFont, a.kumo.textSubtle, 0x4|0x20|0x8000)
	}
	primaryTop := y + headerH
	primary := rect{a.s(x + 1), a.s(primaryTop), a.s(x + w - 1), a.s(y + h - 1)}
	if primary.bottom > primary.top {
		ringedBox(dc, primary, a.kumo.fill, a.kumo.base, a.s(9))
	}
}

// paintKumoBadgeDot renders Kumo's <Badge appearance="dot">:
// a content-hugging pill outline (`ring-kumo-hairline`) on `bg-kumo-base` with a round status dot.
func (a *application) paintKumoBadgeDot(dc uintptr, x, y, maxWidth int32, label string, dotBrush uintptr) {
	prevFont, _, _ := selectObject.Call(dc, a.smallFont)
	measure := rect{0, 0, a.s(maxWidth), a.s(26)}
	drawText.Call(dc, uintptr(unsafe.Pointer(utf(label))), ^uintptr(0), uintptr(unsafe.Pointer(&measure)), 0x400|0x20|0x8000)
	selectObject.Call(dc, prevFont)

	pillW := min(a.s(maxWidth), max(a.s(68), (measure.right-measure.left)+a.s(36)))
	pill := rect{a.s(x), a.s(y), a.s(x) + pillW, a.s(y + 26)}
	ringedBox(dc, pill, a.kumo.hairline, a.kumo.base, a.s(26))

	nullPen, _, _ := getStockObject.Call(8)
	prevPen, _, _ := selectObject.Call(dc, nullPen)
	prevBrush, _, _ := selectObject.Call(dc, dotBrush)
	ellipseGDI.Call(dc, signed(a.s(x+10)), signed(a.s(y+9)), signed(a.s(x+18)), signed(a.s(y+17)))
	selectObject.Call(dc, prevBrush)
	selectObject.Call(dc, prevPen)

	txt := rect{a.s(x + 23), a.s(y + 1), pill.right - a.s(10), a.s(y + 25)}
	paintText(dc, label, txt, a.smallFont, a.kumo.textDefault, 0x4|0x20|0x8000)
}

// paintKumoButton renders Kumo's <Button> variants (`rounded-lg` = 8px, crisp 1px ring,
// and 1px top inner highlight on primary emphasis buttons).
func (a *application) paintKumoButton(dc uintptr, box rect, label string, variant kumoButtonVariant, pressed, disabled, focused bool) {
	r := a.s(8)
	var ring, fill, ink uintptr
	hasTopSheen := false

	switch variant {
	case kumoBtnPrimary:
		ring = a.kumo.brandRing
		fill = a.kumo.brand
		ink = color(255, 255, 255)
		hasTopSheen = true
		if pressed && !disabled {
			fill = a.kumo.brandHover
			hasTopSheen = false
		}
	case kumoBtnSecondaryDestructive:
		ring = a.kumo.line
		fill = a.kumo.base
		ink = a.kumo.textDanger
		if pressed && !disabled {
			fill = a.kumo.dangerTint
		}
	case kumoBtnNav:
		ring, fill, ink = 0, 0, a.kumo.textDefault
		if pressed && !disabled {
			fill = a.kumo.tint
		}
	case kumoBtnNavActive:
		ring, fill, ink = 0, a.kumo.brandTint, a.kumo.textStrong
	default: // kumoBtnSecondary
		ring = a.kumo.line
		fill = a.kumo.base
		ink = a.kumo.textDefault
		if pressed && !disabled {
			fill = a.kumo.tint
		}
	}

	if disabled {
		if variant == kumoBtnNav || variant == kumoBtnNavActive {
			ring, fill = 0, 0
		} else {
			ring, fill = a.kumo.hairline, a.kumo.recessed
		}
		ink = a.kumo.textInactive
		hasTopSheen = false
	}
	if focused && !disabled {
		switch variant {
		case kumoBtnNav, kumoBtnNavActive, kumoBtnPrimary:
		default:
			ring = a.kumo.focusRing
		}
	}

	ringedBox(dc, box, ring, fill, r)
	if hasTopSheen && box.right-box.left > a.s(12) {
		sheen := rect{box.left + a.s(4), box.top + 1, box.right - a.s(4), box.top + 2}
		fillRect.Call(dc, uintptr(unsafe.Pointer(&sheen)), a.kumo.brandTop)
	}
	labelBox, flags := box, uintptr(0x1|0x4|0x20)
	if variant == kumoBtnNav || variant == kumoBtnNavActive {
		if variant == kumoBtnNavActive && box.right-box.left > a.s(8) {
			bar := rect{box.left, box.top + a.s(8), box.left + a.s(3), box.bottom - a.s(8)}
			rounded(dc, bar, a.kumo.brand, a.s(2))
		}
		labelBox.left += a.s(14)
		flags = 0x4 | 0x20 | 0x8000
	}
	paintText(dc, label, labelBox, a.strongFont, ink, flags)
	if focused && !disabled && (variant == kumoBtnPrimary || variant == kumoBtnNav || variant == kumoBtnNavActive) {
		focusBox := rect{box.left + a.s(3), box.top + a.s(3), box.right - a.s(3), box.bottom - a.s(3)}
		drawFocusRect.Call(dc, uintptr(unsafe.Pointer(&focusBox)))
	}
}

// paintWolfMark draws the LazyWolf brand mark: orange rounded tile + white wolf silhouette.
func (a *application) paintWolfMark(dc uintptr, box rect) {
	r := (box.right - box.left) / 5
	if r < a.s(6) {
		r = a.s(6)
	}
	rounded(dc, box, a.kumo.brandAccent, r)
	w := box.right - box.left
	h := box.bottom - box.top
	cx := box.left + w/2
	cy := box.top + h/2 - h/40
	s := w * 2 / 5
	if s < 1 {
		return
	}
	type pt struct{ x, y int32 }
	outline := []pt{
		{cx - s*40/100, cy - s*46/100},
		{cx - s*22/100, cy - s*20/100},
		{cx - s*10/100, cy - s*26/100},
		{cx, cy - s*22/100},
		{cx + s*10/100, cy - s*26/100},
		{cx + s*22/100, cy - s*20/100},
		{cx + s*40/100, cy - s*46/100},
		{cx + s*36/100, cy - s*8/100},
		{cx + s*32/100, cy + s*20/100},
		{cx + s*14/100, cy + s*38/100},
		{cx, cy + s*44/100},
		{cx - s*14/100, cy + s*38/100},
		{cx - s*32/100, cy + s*20/100},
		{cx - s*36/100, cy - s*8/100},
	}
	points := make([]point, len(outline))
	for i, p := range outline {
		points[i] = point{p.x, p.y}
	}
	nullPen, _, _ := getStockObject.Call(8)
	whiteBrush, _, _ := createBrush.Call(color(255, 255, 255))
	prevPen, _, _ := selectObject.Call(dc, nullPen)
	prevBrush, _, _ := selectObject.Call(dc, whiteBrush)
	polygonGDI.Call(dc, uintptr(unsafe.Pointer(&points[0])), uintptr(len(points)))
	selectObject.Call(dc, prevBrush)
	selectObject.Call(dc, prevPen)
	deleteObject.Call(whiteBrush)

	// Eye and nose cutouts in brand orange.
	eyeY := cy - s*2/100
	eyeDX := s * 13 / 100
	ew, eh := s*9/100, s*5/100
	if ew < 1 {
		ew = 1
	}
	if eh < 1 {
		eh = 1
	}
	cutBrush := a.kumo.brandAccent
	prevBrush, _, _ = selectObject.Call(dc, cutBrush)
	prevPen, _, _ = selectObject.Call(dc, nullPen)
	for _, sign := range []int32{-1, 1} {
		ex := cx + sign*eyeDX
		eye := []point{
			{ex - ew, eyeY},
			{ex, eyeY - eh},
			{ex + ew, eyeY},
			{ex, eyeY + eh},
		}
		polygonGDI.Call(dc, uintptr(unsafe.Pointer(&eye[0])), 4)
	}
	ny := cy + s*20/100
	nw := s * 5 / 100
	nh := s * 9 / 100
	if nw < 1 {
		nw = 1
	}
	nose := []point{{cx, ny}, {cx - nw, ny + nh}, {cx + nw, ny + nh}}
	polygonGDI.Call(dc, uintptr(unsafe.Pointer(&nose[0])), 3)
	selectObject.Call(dc, prevBrush)
	selectObject.Call(dc, prevPen)
}

// paintServiceGlyph draws a small geometric glyph for a service kind inside icon tile.
func (a *application) paintServiceGlyph(dc uintptr, box rect, kind string, ink uintptr) {
	cx := (box.left + box.right) / 2
	cy := (box.top + box.bottom) / 2
	s := min((box.right-box.left), (box.bottom-box.top)) * 28 / 100
	if s < a.s(5) {
		s = a.s(5)
	}
	pen, _, _ := createPen.Call(0, uintptr(max(1, a.s(2))), ink)
	nullBrush, _, _ := getStockObject.Call(5) // NULL_BRUSH
	prevPen, _, _ := selectObject.Call(dc, pen)
	prevBrush, _, _ := selectObject.Call(dc, nullBrush)
	setBKMode.Call(dc, 1)
	switch kind {
	case "dashboard":
		// Trend line in a monitor, distinct from the web globe.
		roundRect.Call(dc, signed(cx-s), signed(cy-s*4/5), signed(cx+s), signed(cy+s*4/5), signed(a.s(3)), signed(a.s(3)))
		moveToEx.Call(dc, signed(cx-s*2/3), signed(cy+s/3), 0)
		lineTo.Call(dc, signed(cx-s/5), signed(cy-s/5))
		lineTo.Call(dc, signed(cx+s/5), signed(cy+s/5))
		lineTo.Call(dc, signed(cx+s*2/3), signed(cy-s/3))
	case "http", "https", "browser":
		// Globe: circle + meridians
		ellipseGDI.Call(dc, signed(cx-s), signed(cy-s), signed(cx+s), signed(cy+s))
		ellipseGDI.Call(dc, signed(cx-s/2), signed(cy-s), signed(cx+s/2), signed(cy+s))
		moveToEx.Call(dc, signed(cx-s), signed(cy), 0)
		lineTo.Call(dc, signed(cx+s), signed(cy))
	case "rdp":
		// Monitor
		frame := rect{cx - s, cy - s*3/4, cx + s, cy + s/2}
		roundRect.Call(dc, signed(frame.left), signed(frame.top), signed(frame.right), signed(frame.bottom), signed(a.s(3)), signed(a.s(3)))
		moveToEx.Call(dc, signed(cx-s/2), signed(cy+s/2), 0)
		lineTo.Call(dc, signed(cx+s/2), signed(cy+s/2))
		moveToEx.Call(dc, signed(cx), signed(cy+s/2), 0)
		lineTo.Call(dc, signed(cx), signed(cy+s*4/5))
		moveToEx.Call(dc, signed(cx-s*2/3), signed(cy+s*4/5), 0)
		lineTo.Call(dc, signed(cx+s*2/3), signed(cy+s*4/5))
	case "ssh":
		// Terminal chevron + cursor
		moveToEx.Call(dc, signed(cx-s*3/4), signed(cy-s/2), 0)
		lineTo.Call(dc, signed(cx-s/8), signed(cy))
		lineTo.Call(dc, signed(cx-s*3/4), signed(cy+s/2))
		moveToEx.Call(dc, signed(cx), signed(cy+s/2), 0)
		lineTo.Call(dc, signed(cx+s*3/4), signed(cy+s/2))
	default:
		// Generic app tile
		frame := rect{cx - s, cy - s, cx + s, cy + s}
		roundRect.Call(dc, signed(frame.left), signed(frame.top), signed(frame.right), signed(frame.bottom), signed(a.s(4)), signed(a.s(4)))
		moveToEx.Call(dc, signed(cx-s/2), signed(cy), 0)
		lineTo.Call(dc, signed(cx+s/2), signed(cy))
		moveToEx.Call(dc, signed(cx), signed(cy-s/2), 0)
		lineTo.Call(dc, signed(cx), signed(cy+s/2))
	}
	selectObject.Call(dc, prevBrush)
	selectObject.Call(dc, prevPen)
	deleteObject.Call(pen)
}

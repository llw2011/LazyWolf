//go:build windows

package desktopui

import (
	"syscall"
	"unsafe"
)

var (
	setControlSubclass     = tooltipCommon.NewProc("SetWindowSubclass")
	removeControlSubclass  = tooltipCommon.NewProc("RemoveWindowSubclass")
	defaultControlSubclass = tooltipCommon.NewProc("DefSubclassProc")
	comboSubclass          uintptr
)

func init() { comboSubclass = syscall.NewCallback(comboWindow) }

const comboSubclassID = 0x4c57434f

// Keep the native combobox's keyboard, selection, popup and accessibility
// behavior. Only its closed surface and owner-drawn list items are painted.
func styleCombo(hwnd uintptr, dpi int32) {
	setControlSubclass.Call(hwnd, comboSubclass, comboSubclassID, 0)
	resizeCombo(hwnd, dpi)
}

func resizeCombo(hwnd uintptr, dpi int32) {
	if hwnd == 0 {
		return
	}
	sendMessage.Call(hwnd, 0x153, ^uintptr(0), uintptr((28*dpi+48)/96)) // selection height
	sendMessage.Call(hwnd, 0x153, 0, uintptr((36*dpi+48)/96))           // list item height
}

func comboWindow(hwnd uintptr, msg uint32, w, l, id, data uintptr) uintptr {
	if msg == 0x82 { // WM_NCDESTROY: detach before releasing the native control.
		removeControlSubclass.Call(hwnd, comboSubclass, comboSubclassID)
	}
	a := current
	if a != nil {
		switch msg {
		case 0x0f: // WM_PAINT
			var ps paintStruct
			dc, _, _ := beginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
			if dc != 0 {
				a.paintCombo(hwnd, dc)
			}
			endPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
			return 0
		case 0x318: // WM_PRINTCLIENT, including hidden rendering verification
			a.paintCombo(hwnd, w)
			return 0
		case 0x14:
			return 1
		}
	}
	r, _, _ := defaultControlSubclass.Call(hwnd, uintptr(msg), w, l)
	if msg == 7 || msg == 8 || msg == 0xa || msg == 0x14e || msg == 0x30 { // focus, enable, selection, font
		invalidateRect.Call(hwnd, 0, 0)
	}
	return r
}

func (a *application) paintCombo(hwnd, dc uintptr) {
	if dc == 0 {
		return
	}
	var box rect
	getClientRect.Call(hwnd, uintptr(unsafe.Pointer(&box)))
	fillRect.Call(dc, uintptr(unsafe.Pointer(&box)), a.kumo.canvas)
	ring := a.kumo.line
	fill := a.kumo.control
	ink := a.kumo.textDefault
	focus, _, _ := getFocus.Call()
	isEnabled, _, _ := isWindowEnabled.Call(hwnd)
	if isEnabled == 0 {
		ring = a.kumo.hairline
		fill = a.kumo.recessed
		ink = a.kumo.textInactive
	} else if focus == hwnd {
		ring = a.kumo.focusRing
	}
	ringedBox(dc, box, ring, fill, a.s(8))
	label := box
	label.left += a.s(12)
	label.right -= a.s(32)
	paintText(dc, textOf(hwnd, 256), label, a.font, ink, 0x4|0x20|0x8000)
	arrow := box
	arrow.left = arrow.right - a.s(30)
	arrow.right -= a.s(8)
	paintText(dc, "▾", arrow, a.font, a.kumo.textSubtle, 0x1|0x4|0x20)
}

func (a *application) drawComboItem(d *drawItem) {
	box := d.bounds
	brush, ink := a.kumo.base, a.kumo.textDefault
	if d.state&1 != 0 {
		brush = a.kumo.brandTint
		ink = a.kumo.textStrong
	}
	if d.state&4 != 0 {
		ink = a.kumo.textInactive
	}
	fillRect.Call(d.dc, uintptr(unsafe.Pointer(&box)), brush)
	if d.itemID == 0xffffffff {
		return
	}
	n, _, _ := sendMessage.Call(d.hwnd, 0x149, uintptr(d.itemID), 0)
	if int32(n) < 0 || n > 256 {
		return
	}
	text := make([]uint16, n+1)
	sendMessage.Call(d.hwnd, 0x148, uintptr(d.itemID), uintptr(unsafe.Pointer(&text[0])))
	box.left += a.s(12)
	box.right -= a.s(12)
	paintText(d.dc, syscall.UTF16ToString(text), box, a.font, ink, 0x4|0x20|0x8000)
}

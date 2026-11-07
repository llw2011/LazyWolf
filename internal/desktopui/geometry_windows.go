//go:build windows

package desktopui

import "unsafe"

// Work-area coordinates are physical screen pixels and may be negative on a
// secondary monitor. A valid work area excludes the taskbar and other appbars.
func windowWorkArea(hwnd uintptr) (rect, bool) {
	monitor, _, _ := monitorFromWindow.Call(hwnd, 2) // MONITOR_DEFAULTTONEAREST
	if monitor != 0 {
		info := monitorInfo{}
		info.size = uint32(unsafe.Sizeof(info))
		ok, _, _ := getMonitorInfo.Call(monitor, uintptr(unsafe.Pointer(&info)))
		if ok != 0 && info.work.right > info.work.left && info.work.bottom > info.work.top {
			return info.work, true
		}
	}
	// A display may disappear while the window is being created or moved.
	// Fall back to the primary work area without changing any system setting.
	var work rect
	ok, _, _ := systemParameters.Call(0x30, 0, uintptr(unsafe.Pointer(&work)), 0) // SPI_GETWORKAREA
	return work, ok != 0 && work.right > work.left && work.bottom > work.top
}

// windowSizeWithin caps both preferred and minimum window sizes using the
// same work-area rule. int64 arithmetic avoids overflow across negative-origin
// monitor layouts; the returned dimensions never exceed the positive request.
func windowSizeWithin(work rect, requested point) (point, bool) {
	width, height := int64(work.right)-int64(work.left), int64(work.bottom)-int64(work.top)
	if width <= 0 || height <= 0 || requested.x <= 0 || requested.y <= 0 {
		return point{}, false
	}
	return point{int32(min(width, int64(requested.x))), int32(min(height, int64(requested.y)))}, true
}

func centeredWindowBounds(work rect, requested point) (rect, bool) {
	size, ok := windowSizeWithin(work, requested)
	if !ok {
		return rect{}, false
	}
	left := int64(work.left) + (int64(work.right)-int64(work.left)-int64(size.x))/2
	top := int64(work.top) + (int64(work.bottom)-int64(work.top)-int64(size.y))/2
	return rect{int32(left), int32(top), int32(left + int64(size.x)), int32(top + int64(size.y))}, true
}

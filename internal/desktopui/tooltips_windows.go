//go:build windows

package desktopui

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ttmAddToolW       = 0x0400 + 50
	ttmUpdateTipTextW = 0x0400 + 57
	ttmSetMaxWidth    = 0x0400 + 24
)

var (
	tooltipCommon   = windows.NewLazySystemDLL("comctl32.dll")
	tooltipInit     = tooltipCommon.NewProc("InitCommonControlsEx")
	tooltipIsWindow = user.NewProc("IsWindow")
	tooltipIsChild  = user.NewProc("IsChild")
)

type tooltipInfo struct {
	size, flags    uint32
	owner, id      uintptr
	bounds         rect
	instance       uintptr
	text           *uint16
	data, reserved uintptr
}

// TTTOOLINFOW_V2_SIZE ends after lParam. This subset supports both the
// system common control and an application using the version 6 manifest.
const tooltipInfoSize = uint32(unsafe.Offsetof(tooltipInfo{}.reserved))

type tooltipText struct {
	value  string
	buffer []uint16
	pin    runtime.Pinner
}

// tooltipManager is owned by the window's message-loop thread. Its text is
// static UI guidance, never connection codes, filenames, or other user input.
// Buffers stay pinned until the native control has replaced or released them.
type tooltipManager struct {
	hwnd, owner uintptr
	texts       map[uintptr]*tooltipText
}

func newTooltipManager(owner uintptr, dpi int32) (*tooltipManager, error) {
	valid, _, _ := tooltipIsWindow.Call(owner)
	if valid == 0 {
		return nil, errors.New("invalid tooltip owner")
	}
	init := struct{ size, classes uint32 }{8, 0x000000ff} // ICC_WIN95_CLASSES
	if ok, _, _ := tooltipInit.Call(uintptr(unsafe.Pointer(&init))); ok == 0 {
		return nil, errors.New("tooltip controls unavailable")
	}
	instance, _, _ := moduleHandle.Call(0)
	// A normal, non-activating tooltip: it appears only on hover, not when
	// registered, and never takes keyboard focus from the current form.
	hwnd, _, _ := createWindow.Call(0x08000088, uintptr(unsafe.Pointer(utf("tooltips_class32"))), 0,
		0x80000002, 0x80000000, 0x80000000, 0x80000000, 0x80000000,
		owner, 0, instance, 0) // WS_POPUP | TTS_NOPREFIX
	if hwnd == 0 {
		return nil, errors.New("tooltip window unavailable")
	}
	m := &tooltipManager{hwnd: hwnd, owner: owner, texts: make(map[uintptr]*tooltipText)}
	m.SetDPI(dpi)
	return m, nil
}

// Add registers a descendant control, or replaces its existing hint. It does
// not show a window or change the current focus. Windows handles hover events.
func (m *tooltipManager) Add(control uintptr, text string) error {
	if m == nil || m.hwnd == 0 || text == "" {
		return errors.New("tooltip unavailable")
	}
	child, _, _ := tooltipIsChild.Call(m.owner, control)
	if child == 0 {
		return errors.New("invalid tooltip control")
	}
	// Callers refresh hints after state changes; identical text must not churn
	// the native buffer or re-pin memory on every render.
	if previous := m.texts[control]; previous != nil && previous.value == text {
		return nil
	}
	buffer, err := windows.UTF16FromString(text)
	if err != nil {
		return errors.New("invalid tooltip text")
	}
	entry := &tooltipText{value: text, buffer: buffer}
	entry.pin.Pin(&entry.buffer[0])
	info := tooltipInfo{flags: 0x0001 | 0x0010, owner: m.owner, id: control, text: &entry.buffer[0]} // TTF_IDISHWND | TTF_SUBCLASS
	info.size = tooltipInfoSize
	if previous := m.texts[control]; previous != nil {
		sendMessage.Call(m.hwnd, ttmUpdateTipTextW, 0, uintptr(unsafe.Pointer(&info)))
		previous.pin.Unpin()
	} else if ok, _, _ := sendMessage.Call(m.hwnd, ttmAddToolW, 0, uintptr(unsafe.Pointer(&info))); ok == 0 {
		entry.pin.Unpin()
		return errors.New("tooltip registration failed")
	}
	m.texts[control] = entry
	return nil
}

func (m *tooltipManager) SetDPI(dpi int32) {
	if m == nil || m.hwnd == 0 {
		return
	}
	if dpi <= 0 {
		dpi = 96
	}
	width := (300*int64(min(dpi, 768)) + 48) / 96
	sendMessage.Call(m.hwnd, ttmSetMaxWidth, 0, uintptr(width))
}

// Close is idempotent. Call it on the UI thread before destroying the owner's
// controls so the tooltip releases its subclasses before their handles expire.
func (m *tooltipManager) Close() {
	if m == nil || m.hwnd == 0 {
		return
	}
	if ok, _, _ := destroyWindow.Call(m.hwnd); ok == 0 {
		if live, _, _ := tooltipIsWindow.Call(m.hwnd); live != 0 {
			return // Native code still owns the buffers; do not unpin them.
		}
	}
	m.hwnd, m.owner = 0, 0
	for _, text := range m.texts {
		text.pin.Unpin()
	}
	m.texts = nil
}

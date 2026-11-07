//go:build windows

package desktopui

import (
	"fmt"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestUIFontUsesSelectedFace(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		dc, _, _ := createCompatibleDC.Call(0)
		if dc == 0 {
			return fmt.Errorf("font inspection DC unavailable")
		}
		defer deleteDC.Call(dc)
		for _, font := range []uintptr{a.font, a.titleFont, a.strongFont} {
			if font == 0 {
				return fmt.Errorf("UI font was not created")
			}
			old, _, _ := selectObject.Call(dc, font)
			var face [64]uint16
			n, _, _ := gdi.NewProc("GetTextFaceW").Call(dc, uintptr(len(face)), uintptr(unsafe.Pointer(&face[0])))
			selectObject.Call(dc, old)
			actual := syscall.UTF16ToString(face[:])
			t.Logf("requested=%s actual=%s", a.fontFace, actual)
			if n == 0 || !strings.EqualFold(actual, a.fontFace) {
				return fmt.Errorf("UI font substituted: %q instead of %q", actual, a.fontFace)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

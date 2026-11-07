//go:build windows

package desktopui

import (
	"fmt"
	"testing"

	"lazywolf/internal/desktop"
)

func TestStyledComboKeepsKeyboardSelection(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.page = "launch"
		a.launchService = desktop.Service{Kind: "ssh"}
		a.render()
		h := a.controls[idAuth]
		sendMessage.Call(h, 0x14e, 0, 0)
		sendMessage.Call(h, 0x100, 0x28, 0) // native Down key, no popup or visible window
		if !a.customIdentity() || textOf(h, 100) != "指定私钥文件" {
			return fmt.Errorf("styled dropdown lost native keyboard selection")
		}
		sendMessage.Call(h, 0x100, 0x26, 0)
		if a.customIdentity() || textOf(h, 100) != "系统默认密钥" {
			return fmt.Errorf("styled dropdown did not restore the default selection")
		}
		if open, _, _ := sendMessage.Call(h, 0x157, 0, 0); open != 0 {
			return fmt.Errorf("hidden keyboard test opened a dropdown")
		}
		for _, dpi := range []int32{96, 144, 192} {
			resizeCombo(h, dpi)
			if count, _, _ := sendMessage.Call(h, 0x146, 0, 0); count != 2 {
				return fmt.Errorf("DPI change damaged dropdown items")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

//go:build windows

package clientsvc

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"lazywolf/internal/winelevate"

	"golang.org/x/sys/windows"
)

// Configure is called only by the desktop after a user confirmation. Elevate
// the GUI image itself. Neither a shell nor a command window is involved.
func Configure(hwnd uintptr, data, name string, enable bool) error {
	exe, err := os.Executable()
	tok, e := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || e != nil {
		return errors.New("无法确认当前 Windows 用户")
	}
	action := "remove"
	if enable {
		action = "install"
	}
	args := windows.ComposeCommandLine([]string{"-client-setup", action, "-data", data, "-name", name, "-owner", tok.User.Sid.String()})
	code, err := winelevate.Run(hwnd, exe, args, nil)
	if err != nil {
		return err
	}
	if code != 0 {
		if code == uint32(windows.ERROR_ACCOUNT_RESTRICTION) {
			return errors.New("请使用保存连接的 Windows 账户授权")
		}
		if code == uint32(windows.ERROR_ALREADY_EXISTS) {
			return errors.New("请先关闭已有的开机连接")
		}
		return errors.New("未能更改开机连接，请确认其他懒狼客户端已断开")
	}
	if enable {
		if Tray(false) != nil {
			return errors.New("开机连接已启用，点「托盘菜单」重新打开托盘")
		}
	} else {
		// Ask only our own icon in this session to exit after a successful removal.
		p, err := location()
		if err == nil && secureInstalledImage(p.base, p.exe) == nil {
			cmd := exec.Command(p.exe, "-tray-exit")
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			_ = cmd.Run()
		}
	}
	return nil
}

func CheckOwner(want string) error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || u.User.Sid.String() != want {
		return windows.ERROR_ACCOUNT_RESTRICTION
	}
	return nil
}

//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"lazywolf/internal/desktopsetup"
	"lazywolf/internal/localhostrole"
	"lazywolf/internal/rolemaintenance"
)

// The setup program checks its bundled desktop hash before using this
// versioned, ASCII-only protocol. No names, paths or credentials are returned.
func writeRoles(w io.Writer, desktop string, v rolemaintenance.Overview) error {
	_, err := fmt.Fprintf(w, "LWROLES1\n%s\n%s\n%s\n%s\n", desktop, v.HostEntry(), v.EmbeddedEntry(), v.RelayEntry())
	return err
}

func setupAction(args []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if len(args) == 1 && args[0] == "-setup-roles" {
		v := rolemaintenance.Observe(ctx)
		if ctx.Err() == nil && writeRoles(os.Stdout, desktopsetup.DesktopState(), v) == nil {
			return 0
		}
		return 1
	}
	if len(args) != 2 || args[0] != "-setup-open" {
		return 2
	}
	var err error
	switch args[1] {
	case "host":
		if localhostrole.Inspect(ctx) != localhostrole.Running || localhostrole.Ready(ctx) != nil {
			return 1
		}
		target, _ := windows.UTF16PtrFromString(localhostrole.ConsoleURL)
		err = windows.ShellExecute(0, nil, target, nil, nil, windows.SW_NORMAL)
	case "desktop":
		err = desktopsetup.OpenDesktop()
		if errors.Is(err, desktopsetup.ErrElevated) {
			return 3
		}
	case "relay":
		err = rolemaintenance.OpenRelayManager(ctx)
	default:
		return 2
	}
	if err != nil {
		return 1
	}
	return 0
}

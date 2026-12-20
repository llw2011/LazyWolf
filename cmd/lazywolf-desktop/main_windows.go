//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"

	"lazywolf/internal/client"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/clienttray"
	"lazywolf/internal/desktopui"
	"lazywolf/internal/localupdate"
	"lazywolf/internal/otawindows"
	"lazywolf/internal/paths"
	"lazywolf/internal/rolemaintenance"
	"lazywolf/internal/version"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "-setup-roles" || os.Args[1] == "-setup-open") {
		os.Exit(setupAction(os.Args[1:]))
	}
	if code, handled := localupdate.HandleHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	if code, handled := rolemaintenance.HandleHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == "-client-update" {
		os.Exit(otawindows.Helper(os.Args[2:]))
	}
	if len(os.Args) == 2 {
		var err error
		switch os.Args[1] {
		case "-client-service":
			err = clientsvc.Serve()
		case "-tray":
			err = clienttray.Run(desktopui.OpenManagedService)
		case "-tray-menu":
			err = clienttray.RunWithMenu(desktopui.OpenManagedService)
		case "-tray-check":
			if !clienttray.Running() {
				os.Exit(1)
			}
		case "-tray-exit":
			if !clienttray.Close() {
				os.Exit(1)
			}
		default:
			desktopMain()
		}
		if err != nil {
			os.Exit(1)
		}
		return
	}
	desktopMain()
}

func desktopMain() {
	data := flag.String("data", "", "local client data directory")
	managed := flag.Bool("managed", false, "show the background connection")
	toggle := flag.Bool("toggle", false, "toggle the existing background connection window")
	sshID := flag.String("ssh-service", "", "open a managed SSH sign-in or browser window")
	setup := flag.String("client-setup", "", "check, install, prepare, enable or remove the background client")
	owner := flag.String("owner", "", "profile owner's Windows SID")
	name := flag.String("name", "", "managed client profile")
	printVersion := flag.Bool("version", false, "print version and exit")
	checkUpdate := flag.Bool("check-update", false, "check the signed desktop update without installing")
	flag.Parse()
	if *printVersion {
		fmt.Println("LazyWolf Desktop", version.Version)
		return
	}
	dir, err := paths.Resolve(*data)
	if *checkUpdate {
		if err != nil || *managed || *setup != "" || *toggle || *sshID != "" || *owner != "" || *name != "" || flag.NArg() != 0 {
			os.Exit(2)
		}
		result, ok := desktopui.CheckRelease(context.Background(), dir)
		fmt.Println(result)
		if !ok {
			os.Exit(1)
		}
		return
	}
	if *setup != "" {
		if err == nil {
			err = clientsvc.CheckOwner(*owner)
		}
		if err == nil && *setup == "check" {
			// Read-only staging check. No registration, files or network.
			b, e := client.SealServiceProfile(dir, *name, nil)
			if e == nil {
				e = client.ValidateServiceProfile(b)
			}
			clear(b)
			if e != nil {
				os.Exit(8101)
			}
			return
		}
		if err == nil {
			err = clientsvc.Setup(*setup, dir, *name)
		}
		if err != nil {
			// Report a numeric system error only. A nested error can contain
			// paths, connection details or data supplied by the peer.
			var code windows.Errno
			if errors.As(err, &code) && code != 0 && code < 65536 {
				os.Exit(int(code))
			}
			for i, phase := range []string{"seal:", "register:", "validate:", "preflight status", "activation failed:", "existing service data", "untrusted installation", "installation writable", "unrecognized access", "unexpected service ACL"} {
				if strings.HasPrefix(err.Error(), phase) {
					os.Exit(8101 + i)
				}
			}
			os.Exit(1)
		}
		return
	}
	if err == nil && *managed && *toggle && *sshID == "" {
		err = desktopui.ToggleManaged(dir)
	} else if err == nil && *managed {
		err = desktopui.RunManaged(dir, *sshID)
	} else if err == nil {
		err = desktopui.Run(dir)
	}
	if err != nil {
		desktopui.ReportStartupError()
		fmt.Fprintln(os.Stderr, "LazyWolf Desktop could not start")
		os.Exit(1)
	}
}

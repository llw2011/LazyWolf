//go:build windows

package main

import (
	"flag"
	"fmt"
	"lazywolf/internal/desktopui"
	"lazywolf/internal/paths"
	"lazywolf/internal/version"
	"os"
)

func main() {
	data := flag.String("data", "", "local client data directory")
	printVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *printVersion {
		fmt.Println("LazyWolf Desktop", version.Version)
		return
	}
	dir, err := paths.Resolve(*data)
	if err == nil {
		err = desktopui.Run(dir)
	}
	if err != nil {
		desktopui.ReportStartupError()
		fmt.Fprintln(os.Stderr, "LazyWolf Desktop could not start")
		os.Exit(1)
	}
}

//go:build !windows

package main

import (
	"fmt"
	"os"
)

func maybeRunWindowsService() (int, bool) { return 0, false }

func cmdService(args []string) int {
	fmt.Fprintln(os.Stderr, "lazywolf service: Windows only")
	return 2
}

//go:build !windows

package main

import (
	"fmt"
	"os"
)

// readSecretLine reads a line from stdin. LazyWolf runs on Windows; this
// build only exists for tests and cannot turn off terminal echo (no
// golang.org/x/term in the module graph), so it says so.
func readSecretLine(prompt string) ([]byte, bool, error) {
	fi, err := os.Stdin.Stat()
	interactive := err == nil && fi.Mode()&os.ModeCharDevice != 0
	if interactive {
		fmt.Fprint(os.Stderr, "(input is echoed on this platform) "+prompt)
	}
	line, err := readLine(os.Stdin)
	return line, interactive, err
}

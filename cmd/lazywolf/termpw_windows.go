package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// readSecretLine reads a line from stdin. On a console, echo is turned
// off while reading; redirected input is read as is (one line).
func readSecretLine(prompt string) ([]byte, bool, error) {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		line, err := readLine(os.Stdin)
		return line, false, err
	}
	fmt.Fprint(os.Stderr, prompt)
	if err := windows.SetConsoleMode(h, (mode&^windows.ENABLE_ECHO_INPUT)|windows.ENABLE_LINE_INPUT|windows.ENABLE_PROCESSED_INPUT); err != nil {
		return nil, true, fmt.Errorf("cannot turn off echo: %w", err)
	}
	line, err := readLine(os.Stdin)
	_ = windows.SetConsoleMode(h, mode)
	fmt.Fprintln(os.Stderr)
	return line, true, err
}

// Package wglog adapts wireguard-go's logger and scrubs key-like text. It
// imports only wireguard-go's device package (no gVisor, no OS specifics)
// so the platform-neutral tunnel core can use it.
package wglog

import (
	"fmt"
	"regexp"

	"golang.zx2c4.com/wireguard/device"
)

var keyish = regexp.MustCompile(`[0-9a-fA-F]{64}|[A-Za-z0-9+/]{43}=`)

// ScrubKeys replaces anything in s that looks like a hex or base64
// WireGuard key with "[key]".
func ScrubKeys(s string) string { return keyish.ReplaceAllString(s, "[key]") }

// NewLogger adapts logf to wireguard-go's logger: each line is written as
// "wireguard: <line>" with key-like strings scrubbed. Verbose lines are
// discarded unless verbose is set.
func NewLogger(logf func(format string, args ...any), verbose bool) *device.Logger {
	errf := func(format string, args ...any) {
		logf("wireguard: %s", ScrubKeys(fmt.Sprintf(format, args...)))
	}
	verbf := device.DiscardLogf
	if verbose {
		verbf = errf
	}
	return &device.Logger{Verbosef: verbf, Errorf: errf}
}

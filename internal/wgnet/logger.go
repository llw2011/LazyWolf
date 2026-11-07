package wgnet

import (
	"golang.zx2c4.com/wireguard/device"

	"lazywolf/internal/wglog"
)

// ScrubKeys replaces anything in s that looks like a hex or base64
// WireGuard key with "[key]" (see wglog.ScrubKeys).
func ScrubKeys(s string) string { return wglog.ScrubKeys(s) }

// NewLogger adapts logf to wireguard-go's logger (see wglog.NewLogger).
func NewLogger(logf func(format string, args ...any), verbose bool) *device.Logger {
	return wglog.NewLogger(logf, verbose)
}

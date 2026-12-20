//go:build !windows

package browserhost

import (
	"context"

	"lazywolf/internal/homebrowser"
)

func Available() bool           { return false }
func UnavailableReason() string { return "unsupported" }

func EnableServiceWorker()           {}
func TryWorker([]string) (int, bool) { return 0, false }

func Open(context.Context, homebrowser.Policy, homebrowser.Viewport) (homebrowser.Surface, error) {
	return nil, homebrowser.ErrInvalidSession
}

func OpenLocal(context.Context, homebrowser.Policy, homebrowser.Viewport) (homebrowser.Surface, error) {
	return nil, homebrowser.ErrInvalidSession
}

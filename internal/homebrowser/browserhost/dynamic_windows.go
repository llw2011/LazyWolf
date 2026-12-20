//go:build windows

package browserhost

import (
	"context"

	"lazywolf/internal/homebrowser"
	"lazywolf/internal/homebrowser/internal/singlepage"
)

func openDynamic(ctx context.Context, p homebrowser.Policy, v homebrowser.Viewport) (homebrowser.Surface, error) {
	if ctx == nil || !v.Valid() || !singlepage.Available() {
		return nil, homebrowser.ErrInvalidSession
	}
	b, origin, path, err := dynamicPage(ctx, p)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return singlepage.OpenDynamicAt(ctx, v, b, origin.load, path, p.Dashboard())
}

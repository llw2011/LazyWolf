package homebrowser

import (
	"context"
	"time"
)

// DashboardPNG owns a single isolated surface. Its caller supplies a live
// authorization and deadline. There is no input channel or reusable session.
func DashboardPNG(ctx context.Context, p Policy, open OpenSurface) (data []byte, err error) {
	if !p.Dashboard() || open == nil || ctx.Err() != nil {
		return nil, ErrInvalidSession
	}
	size := Viewport{Width: 1280, Height: 720}
	ctx, cancel := context.WithCancel(ctx)
	view, err := open(ctx, p, size)
	defer func() {
		cancel()
		if view != nil && view.Close() != nil {
			clear(data)
			data, err = nil, ErrInvalidSession
		}
	}()
	if err != nil {
		return nil, err
	}
	if view == nil {
		return nil, ErrInvalidSession
	}
	if live, ok := view.(ChangingSurface); ok {
		// Give asynchronously drawn charts one quiet interval, but don't
		// wait indefinitely for animation to stop. Only capture once.
		waitForPaint(ctx, live.Changes())
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err = view.Snapshot(ctx)
	if err != nil || ctx.Err() != nil || len(data) > 4<<20 || validateImage(data, size) != nil {
		clear(data)
		return nil, ErrFrame
	}
	return data, nil
}

func waitForPaint(ctx context.Context, changes <-chan struct{}) {
	const quiet = 450 * time.Millisecond
	idle := time.NewTimer(quiet)
	defer idle.Stop()
	limit := time.NewTimer(2 * time.Second)
	defer limit.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-idle.C:
			return
		case <-limit.C:
			return
		case _, ok := <-changes:
			if !ok {
				return
			}
			idle.Reset(quiet)
		}
	}
}

//go:build windows

package browserhost

import (
	"context"

	"lazywolf/internal/homebrowser"
	"lazywolf/internal/homebrowser/internal/singlepage"
)

func Available() bool {
	return UnavailableReason() == ""
}

// UnavailableReason reports only stable, non-identifying categories to admins.
// Opening a window always repeats the actual security checks.
func UnavailableReason() string {
	if currentSession.Load() == nil {
		if !singlepage.Installed() {
			return "browser_missing"
		}
		if !singlepage.Available() {
			return "user_restricted"
		}
		return ""
	}
	user, reason := serviceUser()
	if reason == "" {
		user.token.Close()
	}
	return reason
}

func Open(ctx context.Context, p homebrowser.Policy, v homebrowser.Viewport) (homebrowser.Surface, error) {
	if ctx == nil || ctx.Err() != nil || !v.Valid() || p.StartURL() == "" {
		return nil, homebrowser.ErrInvalidSession
	}
	if singlepage.Available() {
		return OpenLocal(ctx, p, v)
	}
	session := currentSession.Load()
	if session == nil {
		return nil, homebrowser.ErrInvalidSession
	}
	user, reason := serviceUser()
	if reason != "" {
		return nil, homebrowser.ErrInvalidSession
	}
	defer user.token.Close()
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(session.ctx, cancel)
	release := func() {
		stop()
		cancel()
	}
	conn, wait, err := user.launch(ctx)
	if err != nil {
		release()
		return nil, homebrowser.ErrInvalidSession
	}
	return openWorker(ctx, p, v, conn, func() error {
		release()
		return wait()
	})
}

// OpenLocal never delegates. This is the only entry point from a worker.
func OpenLocal(ctx context.Context, p homebrowser.Policy, v homebrowser.Viewport) (homebrowser.Surface, error) {
	if ctx == nil || ctx.Err() != nil || !v.Valid() || p.StartURL() == "" || !singlepage.Available() {
		return nil, homebrowser.ErrInvalidSession
	}
	if p.Dynamic() {
		return openDynamic(ctx, p, v)
	}
	return openStatic(ctx, p, v)
}

func openStatic(ctx context.Context, p homebrowser.Policy, v homebrowser.Viewport) (homebrowser.Surface, error) {
	b, err := fetch(ctx, p)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	s, err := singlepage.Open(ctx, v, b)
	if err != nil {
		return nil, err
	}
	return s, nil
}

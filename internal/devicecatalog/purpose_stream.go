package devicecatalog

import (
	"context"
	"errors"
	"net/http"

	"lazywolf/internal/tlspin"
)

// WatchPurpose stays subscribed for the lifetime of ctx, even when no request
// is pending, so the first request and every later decision are pushed. It
// never replays a submission. Each upgrade begins with the latest state, so
// even a decision made during a disconnect is delivered.
func WatchPurpose(ctx context.Context, src Source, apply func(PurposeState)) error {
	defer src.Clear()
	return watchReview(ctx, &src, PurposePath, PurposeWatchHeaderValue, maxPurposeReply, decodePurpose, apply)
}

// On reconnect, subscribe to fresh state. Never replay a write. Purpose
// changes wait for one decision; the share list follows multiple decisions
// as well as grants and provider presence until its page closes.
func watchReview[T any](ctx context.Context, src *Source, path, watch string, limit int64, decode func([]byte) (T, error), apply func(T)) error {
	if apply == nil {
		return ErrUnsupported
	}
	for ctx.Err() == nil {
		// Discover the actual mount and capability once. A legacy host can
		// still serve a manual refresh, but must not get a stream request.
		var err error
		if !src.watch {
			var initial T
			initial, err = requestDeviceState(ctx, src, http.MethodGet, nil, path, watch, limit, decode)
			// Legacy hosts that do not advertise streaming still get the
			// initial read delivered before the watch ends.
			if err == nil && !src.watch {
				if ctx.Err() == nil {
					apply(initial)
				}
				return ErrUnsupported
			}
		}
		connected := false
		if err == nil {
			connected, err = watchStateOnce(ctx, src, watch, uint64(limit), decode, apply)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch {
		case errors.Is(err, ErrUnsupported), errors.Is(err, ErrAuth),
			errors.Is(err, ErrReply), errors.Is(err, tlspin.ErrMismatch):
			return err
		}
		if connected {
			// The peer or network closed an established stream: reconnect
			// immediately on that event, never after a timer.
			continue
		}
		if src.Retry == nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-src.Retry:
		}
	}
	return ctx.Err()
}

func watchStateOnce[T any](ctx context.Context, s *Source, watch string, limit uint64, decode func([]byte) (T, error), apply func(T)) (bool, error) {
	stream := PeerStream{Origin: s.origin, APIPrefix: s.prefix, Pin: s.pin, DeviceID: s.id}
	ws, err := stream.openStream(ctx, 0, &s.token, watch)
	if err != nil {
		return false, err
	}
	defer ws.Close()
	stop := context.AfterFunc(ctx, func() { _ = ws.Close() })
	defer stop()
	connected := false
	for ctx.Err() == nil {
		b, err := readStreamMessage(ws, limit)
		if err != nil {
			return connected, err
		}
		state, err := decode(b)
		if err != nil {
			return connected, err
		}
		if ctx.Err() != nil {
			break
		}
		apply(state)
		connected = true
	}
	return connected, ctx.Err()
}

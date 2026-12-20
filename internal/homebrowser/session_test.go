package homebrowser

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestSessionRefusesInactiveLeaseBeforeLaunch(t *testing.T) {
	ctx := t.Context()
	disconnected, disconnect := context.WithCancel(ctx)
	disconnect()
	live, ended := make(chan struct{}), make(chan struct{})
	close(ended)
	noLaunch := func(context.Context) error {
		t.Fatal("browser started without a live grant and connection")
		return nil
	}
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		revoked <-chan struct{}
		limit   time.Duration
		want    error
	}{
		{"missing connection", nil, live, time.Minute, ErrInvalidSession},
		{"missing grant", ctx, nil, time.Minute, ErrInvalidSession},
		{"missing lifetime", ctx, live, 0, ErrInvalidSession},
		{"negative lifetime", ctx, live, -time.Second, ErrInvalidSession},
		{"disconnected", disconnected, live, time.Minute, context.Canceled},
		{"revoked", ctx, ended, time.Minute, ErrRevoked},
	} {
		if err := RunSession(tc.ctx, tc.revoked, tc.limit, noLaunch); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
	if err := RunSession(ctx, live, time.Minute, nil); !errors.Is(err, ErrInvalidSession) {
		t.Fatal("missing driver accepted", err)
	}
}

func TestSessionDeadlineIncludesLaunch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, limit := range []time.Duration{time.Minute, time.Hour} {
			start := time.Now()
			parent, disconnect := context.WithTimeout(t.Context(), 10*time.Minute)
			want := start.Add(min(limit, 10*time.Minute))
			err := RunSession(parent, make(chan struct{}), limit, func(ctx context.Context) error {
				if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(want) {
					t.Fatalf("wrong browser deadline %v", deadline)
				}
				<-ctx.Done()
				return nil
			})
			disconnect()
			if !errors.Is(err, context.DeadlineExceeded) || !time.Now().Equal(want) {
				t.Fatalf("timeout at %v, want %v: %v", time.Now(), want, err)
			}
		}
	})
}

func TestSessionStopsOnlyAffectedBrowsersAndWaitsForCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		lease := make(chan struct{})
		peer, disconnect := context.WithCancelCause(t.Context())
		lost := errors.New("connection closed")
		begin := func(parent context.Context, grant <-chan struct{}) (context.Context, <-chan error) {
			started := make(chan context.Context)
			result := make(chan error, 1)
			go func() {
				cleaned := false
				err := RunSession(parent, grant, time.Hour, func(ctx context.Context) error {
					defer func() { cleaned = true }()
					started <- ctx
					<-ctx.Done()
					return ctx.Err()
				})
				if !cleaned {
					t.Error("returned before browser cleanup")
				}
				result <- err
			}()
			return <-started, result
		}
		first, result1 := begin(peer, lease)
		second, result2 := begin(t.Context(), lease)
		other, result3 := begin(t.Context(), lease)
		unrelated := make(chan struct{})
		control, result4 := begin(t.Context(), unrelated)

		disconnect(lost)
		synctest.Wait()
		if !errors.Is(<-result1, lost) || !errors.Is(context.Cause(first), lost) || second.Err() != nil {
			t.Fatal("disconnection leaked between independent sessions")
		}
		close(lease)
		synctest.Wait()
		if !errors.Is(<-result2, ErrRevoked) || !errors.Is(<-result3, ErrRevoked) ||
			!errors.Is(context.Cause(second), ErrRevoked) || !errors.Is(context.Cause(other), ErrRevoked) {
			t.Fatal("not all sessions sharing the revoked grant were closed")
		}
		if control.Err() != nil || time.Since(start) != 0 {
			t.Fatal("revocation affected another grant or waited for a timer")
		}
		close(unrelated)
		if !errors.Is(<-result4, ErrRevoked) {
			t.Fatal("control session did not close")
		}
	})
}

func TestSessionRetiresContextOnEveryExit(t *testing.T) {
	live := make(chan struct{})
	failure := errors.New("browser failed")
	for _, cause := range []error{nil, failure} {
		var child context.Context
		err := RunSession(t.Context(), live, time.Minute, func(ctx context.Context) error {
			child = ctx
			return cause
		})
		if err != cause || child.Err() != context.Canceled || t.Context().Err() != nil {
			t.Fatalf("unexpected exit: %v", err)
		}
	}
	err := RunSession(t.Context(), live, time.Minute, func(ctx context.Context) error {
		close(live)
		return nil
	})
	if !errors.Is(err, ErrRevoked) {
		t.Fatalf("success reported after grant ended: %v", err)
	}
}

func TestSessionRetiresContextOnDriverPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var child context.Context
		defer func() {
			if recover() != "launch failed" || child == nil || child.Err() != context.Canceled {
				t.Fatal("driver panic was swallowed or an active session was left behind")
			}
		}()
		_ = RunSession(t.Context(), make(chan struct{}), time.Minute, func(ctx context.Context) error {
			child = ctx
			panic("launch failed")
		})
	})
}

package homebrowser

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalidSession = errors.New("homebrowser: invalid session")
	ErrRevoked        = errors.New("homebrowser: access revoked")
)

// RunSession supervises one browser for one authenticated connection. The
// server supplies a lease for the admitted device and application. It must
// close revoked when that grant ends, even if a new grant replaces it.
//
// run creates a fresh browser and profile, uses the supplied context for
// blocking operations and completes cleanup before returning. RunSession
// never detaches run or hands its context to another connection.
func RunSession(ctx context.Context, revoked <-chan struct{}, limit time.Duration, run func(context.Context) error) error {
	if ctx == nil || revoked == nil || limit <= 0 || run == nil {
		return ErrInvalidSession
	}

	lifetime, stop := context.WithTimeout(ctx, limit)
	defer stop()
	session, cancel := context.WithCancelCause(lifetime)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-revoked:
			cancel(ErrRevoked)
		case <-session.Done():
		}
	}()
	defer func() {
		cancel(nil)
		<-finished
	}()

	// Do not rely on the watcher being scheduled before launch, or before
	// run returns its last result. A closed lease can never become valid again.
	check := func() error {
		select {
		case <-revoked:
			cancel(ErrRevoked)
		default:
		}
		return context.Cause(session)
	}
	if err := check(); err != nil {
		return err
	}
	err := run(session)
	if cause := check(); cause != nil {
		return cause
	}
	return err
}

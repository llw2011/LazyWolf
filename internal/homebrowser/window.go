package homebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"image/png"
	"io"
	"net"
	"sync"
	"time"

	"lazywolf/internal/devicecatalog"
)

// Surface owns exactly one private window. No URL, browser protocol, arbitrary
// key or desktop handle is ever passed in by the viewer. Closing it also
// disposes of the temporary profile. All calls are serialized.
type Surface interface {
	Apply(context.Context, Input) error
	Snapshot(context.Context) ([]byte, error)
	Close() error
}

// ChangingSurface signals invalidation without polling or sending any page data.
type ChangingSurface interface {
	Surface
	Changes() <-chan struct{}
}

type OpenSurface func(context.Context, Policy, Viewport) (Surface, error)

var ErrFrame = errors.New("homebrowser: invalid frame")

const (
	maxInputBytes = 4096
	maxImageBytes = 10 << 20
)

// ServeWindow consumes one already authenticated, encrypted stream and a
// grant from the server. This is not a listener. A disconnect terminates the
// session; reopening always requires fresh authorization and a new surface.
// The first frame and action replies are ordinary PNGs. A separate marker
// distinguishes page invalidation from acknowledgement of an action.
func ServeWindow(parent context.Context, revoked <-chan struct{}, limit time.Duration, conn net.Conn, policy Policy, v Viewport, open OpenSurface) error {
	if conn == nil {
		return ErrInvalidSession
	}
	closeStream := sync.OnceFunc(func() { _ = conn.Close() })
	defer closeStream()
	if !v.Valid() || policy.StartURL() == "" || open == nil {
		return ErrInvalidSession
	}
	return RunSession(parent, revoked, limit, func(live context.Context) (err error) {
		ctx, cancel := context.WithCancelCause(live)
		// A lease can close while input is buffered or a frame is being
		// prepared. The cancellation watcher may not have run yet.
		check := func() error {
			select {
			case <-revoked:
				cancel(ErrRevoked)
			default:
			}
			return context.Cause(ctx)
		}
		// Keep reading even while the renderer is busy so EOF cancels a blocked
		// launch or capture. One outstanding input is enough for this protocol.
		input := make(chan Input, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				data, err := readPacket(conn, maxInputBytes)
				if err != nil {
					cancel(err)
					return
				}
				action, err := DecodeInput(data, v)
				if policy.Dashboard() && action.Kind != "scroll" {
					cancel(ErrInvalidInput)
					return
				}
				if err != nil {
					cancel(err)
					return
				}
				select {
				case input <- action:
				default:
					cancel(ErrFrame)
					return
				}
			}
		}()
		var window Surface
		stop := context.AfterFunc(ctx, closeStream)
		defer func() {
			stop()
			// Drivers may need cancellation to join outstanding render jobs,
			// including a partially opened surface on startup failure.
			cancel(nil)
			closeStream()
			if window != nil {
				err = errors.Join(err, window.Close())
			}
			<-done
		}()
		if cause := check(); cause != nil {
			return cause
		}
		window, err = open(ctx, policy, v)
		if err != nil {
			return err
		}
		if window == nil {
			return ErrInvalidSession
		}
		var changes <-chan struct{}
		if policy.Dynamic() {
			livePage, ok := window.(ChangingSurface)
			if !ok {
				return ErrInvalidSession
			}
			if changes = livePage.Changes(); changes == nil {
				return ErrInvalidSession
			}
		}
		out := frameWriter{conn, check}
		var previous [sha256.Size]byte
		send := func(update bool) error {
			if cause := check(); cause != nil {
				return cause
			}
			frame, err := window.Snapshot(ctx)
			if err != nil {
				return err
			}
			if cause := check(); cause != nil {
				return cause
			}
			if changes != nil {
				if len(frame) > maxImageBytes {
					return ErrFrame
				}
				// One digest is enough. An unchanged gesture reply must still
				// acknowledge the pending input, even when no pixels moved.
				digest := sha256.Sum256(frame)
				if update && digest == previous {
					return nil
				}
				previous = digest
			}
			if err := validateImage(frame, v); err != nil {
				return err
			}
			if update {
				if len(frame) >= devicecatalog.WindowImageMax {
					return ErrFrame
				}
				frame = append([]byte{devicecatalog.WindowUpdate}, frame...)
			}
			return writePacket(out, frame)
		}
		if err := send(false); err != nil {
			return err
		}
		for {
			in, update, err := nextWindowEvent(ctx, input, changes)
			if err != nil {
				return err
			}
			if !update {
				if cause := check(); cause != nil {
					return cause
				}
				if err := window.Apply(ctx, in); err != nil {
					return err
				}
			}
			if err := send(update); err != nil {
				return err
			}
		}
	})
}

// A continuously changing page should never hold a queued tap behind another
// repaint. The gesture's own snapshot also covers any pending invalidation.
func nextWindowEvent(ctx context.Context, input <-chan Input, changes <-chan struct{}) (Input, bool, error) {
	select {
	case <-ctx.Done():
		return Input{}, false, context.Cause(ctx)
	case in := <-input:
		return in, false, nil
	case _, ok := <-changes:
		if !ok {
			return Input{}, false, ErrInvalidSession
		}
		select {
		case in := <-input:
			return in, false, nil
		default:
			return Input{}, true, nil
		}
	}
}

// Check each write: the length header may have blocked until after revocation.
type frameWriter struct {
	io.Writer
	check func() error
}

func (w frameWriter) Write(b []byte) (int, error) {
	if err := w.check(); err != nil {
		return 0, err
	}
	return w.Writer.Write(b)
}

func validateImage(data []byte, v Viewport) error {
	if len(data) > maxImageBytes {
		return ErrFrame
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width != v.Width || cfg.Height != v.Height {
		return ErrFrame
	}
	// Validate the entire bounded image, including checksums and exact end.
	r := bytes.NewReader(data)
	if _, err := png.Decode(r); err != nil || r.Len() != 0 {
		return ErrFrame
	}
	return nil
}

func writePacket(w io.Writer, data []byte) error {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	for _, part := range [][]byte{size[:], data} {
		n, err := w.Write(part)
		if err != nil {
			return err
		}
		if n != len(part) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readPacket(r io.Reader, limit uint32) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > limit {
		return nil, ErrFrame
	}
	data := make([]byte, n)
	_, err := io.ReadFull(r, data)
	return data, err
}

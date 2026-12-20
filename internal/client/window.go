package client

import (
	"context"
	"fmt"
	"sync"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

// WindowStream carries only frames and individual input events. A viewer
// cannot select a host, supply a URL or extract credentials from this API.
type WindowStream interface {
	ReadMessage() ([]byte, error)
	WriteMessage([]byte) error
	Close() error
}

type linkedWindow struct {
	*devicecatalog.WindowSocket
	once      sync.Once
	stop      func()
	dashboard bool
	size      devicecatalog.WindowSize
}

// Enforce the grant's restrictions before forwarding input from either the
// standalone UI or an installed service's named pipe (including older GUIs).
func (w *linkedWindow) WriteMessage(data []byte) error {
	if w.dashboard {
		in, err := devicecatalog.DecodeWindowInput(data, w.size)
		if err != nil || in.Kind != "scroll" {
			return devicecatalog.ErrInvalidWindowInput
		}
	}
	return w.WindowSocket.WriteMessage(data)
}

func (w *linkedWindow) Close() error {
	var err error
	w.once.Do(func() {
		w.stop()
		err = w.WindowSocket.Close()
	})
	return err
}

// OpenWindow resolves the opaque, purpose-bound ID again inside the tunnel.
// Keep both the dial and the stream bound to this exact grant, even if a
// later catalog grants the same service again.
func (t *Tunnel) OpenWindow(ctx context.Context, id string, size devicecatalog.WindowSize) (WindowStream, error) {
	if !size.Valid() || ctx.Err() != nil || t.opt.windowToken == nil {
		return nil, devicecatalog.ErrUnsupported
	}
	var grant launchRow
	t.launch.mu.Lock()
	for _, row := range t.launch.rows {
		if row.window != nil && row.service.ID == id {
			grant = row
			break
		}
	}
	t.launch.mu.Unlock()
	if grant.window == nil || grant.window.Err() != nil {
		return nil, devicecatalog.ErrAuth
	}
	p := t.profile
	pin, err := tlspin.Parse(p.ConsoleSPKISHA256)
	if err != nil || pin.IsZero() {
		return nil, devicecatalog.ErrUnsupported
	}
	token, err := t.opt.windowToken(grant.windowID)
	defer clear(token[:])
	if err != nil {
		return nil, devicecatalog.ErrAuth
	}
	lifetime, cancel := context.WithCancel(grant.window)
	stop := context.AfterFunc(ctx, cancel)
	viewport := fmt.Sprintf("%dx%d", size.Width, size.Height)
	socket, err := devicecatalog.DialWindow(lifetime, p.ConsoleOrigin, p.APIPrefix, p.DeviceID, grant.windowID, viewport, pin, token)
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	w := &linkedWindow{WindowSocket: socket, stop: func() { stop(); cancel() }, dashboard: grant.service.Kind == "dashboard", size: size}
	context.AfterFunc(lifetime, func() { _ = w.Close() })
	if ctx.Err() != nil || lifetime.Err() != nil {
		_ = w.Close()
		return nil, context.Canceled
	}
	return w, nil
}

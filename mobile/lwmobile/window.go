package lwmobile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"sync"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

// WindowListener receives the first image, then one image per action.
// Callbacks run off the UI thread. A local Close suppresses OnClosed.
type WindowListener interface {
	OnFrame(png []byte)
	// OnUpdate never acknowledges an outstanding gesture.
	OnUpdate(png []byte)
	OnClosed(code string)
}

// HomeWindow owns exactly one live stream. No profile, PSK, image, or
// transcript is retained for reopening. A new session needs fresh admission.
type HomeWindow struct {
	mu      sync.Mutex
	view    devicecatalog.WindowSize
	cancel  context.CancelFunc
	socket  *devicecatalog.WindowSocket
	waiting *time.Timer
	closed  bool
}

func OpenHomeWindow(profileJSON string, psk []byte, serviceID string, width, height int32, listener WindowListener) (*HomeWindow, error) {
	var key keys.PresharedKey
	defer key.Zero()
	p, err := catalogProfile(profileJSON, psk, &key)
	if err != nil {
		return nil, err
	}
	v := devicecatalog.WindowSize{Width: int(width), Height: int(height)}
	if listener == nil || !v.Valid() {
		return nil, newErr(CodeProfile, "invalid window request")
	}
	pin, err := tlspin.Parse(p.ConsoleSPKISHA256)
	if err != nil || pin.IsZero() {
		return nil, newErr(CodeProfile, "invalid window profile")
	}
	token, err := devicecatalog.DeriveWindowToken(key, p.ServerPublicKey, p.DeviceID, serviceID)
	if err != nil {
		return nil, catalogError(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Minute)
	w := &HomeWindow{view: v, cancel: cancel}
	origin, prefix, id := p.ConsoleOrigin, p.APIPrefix, p.DeviceID
	go func() {
		defer cancel()
		// Leave one short recovery opportunity after a full dial timeout.
		dial, stop := context.WithTimeout(ctx, devicecatalog.Timeout+5*time.Second)
		ws, err := devicecatalog.DialWindow(dial, origin, prefix, id, serviceID, fmt.Sprintf("%dx%d", width, height), pin, token)
		clear(token[:])
		stop()
		if err != nil {
			code := "unavailable"
			switch {
			case errors.Is(err, devicecatalog.ErrAuth):
				code = "denied"
			case errors.Is(err, devicecatalog.ErrWindowBusy):
				code = "busy"
			case errors.Is(err, devicecatalog.ErrThrottled):
				code = "throttled"
			case errors.Is(err, tlspin.ErrMismatch):
				code = "pin_mismatch"
			}
			w.finish(listener, code)
			return
		}
		unwatch := context.AfterFunc(ctx, func() { ws.Close() })
		defer unwatch()
		defer ws.Close()
		w.receive(ws, listener)
	}()
	return w, nil
}

func (w *HomeWindow) receive(ws *devicecatalog.WindowSocket, listener WindowListener) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.socket = ws
	w.awaitImage()
	w.mu.Unlock()
	code := "first_frame"
	haveFrame := false
	for {
		b, err := ws.ReadMessage()
		if err != nil || len(b) == 0 {
			break
		}
		update := b[0] == devicecatalog.WindowUpdate
		if update {
			b = b[1:]
		}
		if (update && !haveFrame) || !validWindowPNG(b, w.view) {
			break
		}
		w.mu.Lock()
		if update && !w.closed {
			w.mu.Unlock()
			listener.OnUpdate(b)
			continue
		}
		if w.closed || w.waiting == nil || !w.waiting.Stop() {
			w.mu.Unlock()
			break
		}
		w.waiting = nil
		w.mu.Unlock()
		code = "disconnected"
		haveFrame = true
		listener.OnFrame(b)
	}
	w.finish(listener, code)
}

// Reject inconsistent dimensions and truncated data before the bitmap
// reaches the platform decoder. Both the packet and viewport have caps.
func validWindowPNG(b []byte, view devicecatalog.WindowSize) bool {
	cfg, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil || cfg.Width != view.Width || cfg.Height != view.Height {
		return false
	}
	rd := bytes.NewReader(b)
	_, err = png.Decode(rd)
	return err == nil && rd.Len() == 0
}

// Caller holds mu. Control traffic must not keep an unresponsive page alive.
func (w *HomeWindow) awaitImage() {
	w.waiting = time.AfterFunc(25*time.Second, w.cancel)
}

// Send admits only one checked action between responses. Socket backpressure
// and teardown never block Android's input or lifecycle thread.
func (w *HomeWindow) Send(inputJSON string) error {
	if len(inputJSON) > devicecatalog.WindowInputMax {
		return devicecatalog.ErrInvalidWindowInput
	}
	b := []byte(inputJSON)
	if _, err := devicecatalog.DecodeWindowInput(b, w.view); err != nil {
		return devicecatalog.ErrInvalidWindowInput
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.socket == nil || w.waiting != nil {
		return devicecatalog.ErrUnavailable
	}
	w.awaitImage()
	go func(ws *devicecatalog.WindowSocket) {
		defer clear(b)
		if ws.WriteMessage(b) != nil {
			w.cancel()
		}
	}(w.socket)
	return nil
}

func (w *HomeWindow) finish(listener WindowListener, code string) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	if w.waiting != nil {
		w.waiting.Stop()
		w.waiting = nil
	}
	w.socket = nil
	cancel := w.cancel
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if listener != nil {
		listener.OnClosed(code)
	}
}

func (w *HomeWindow) Close() { w.finish(nil, "") }

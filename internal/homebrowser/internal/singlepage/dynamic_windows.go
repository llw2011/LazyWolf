//go:build windows

package singlepage

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lazywolf/internal/homebrowser"
)

// The site still lives in an opaque sandbox. Only the synthetic origin can
// supply resources, and it never has a route out of the renderer.
const dynamicPolicy = "default-src 'none'; frame-src 'none'; worker-src 'none'; " +
	"style-src 'unsafe-inline' https://window.invalid; script-src 'unsafe-inline' https://window.invalid; " +
	"connect-src https://window.invalid; img-src https://window.invalid; font-src https://window.invalid; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors https://window.invalid"

// An isolated world shares the DOM, but its binding and timer are inaccessible
// to page code. Coalesce changes and never run a timer on an idle document.
const observe = `(() => {
  if (window === top || location.origin !== 'https://window.invalid') return;
  let pending = false;
  function changed() {
    if (pending) return;
    pending = true;
    setTimeout(() => { pending = false; globalThis.lazywolfChanged('paint') }, 200);
  }
  new MutationObserver(changed).observe(document, {subtree:true,childList:true,attributes:true,characterData:true});
  addEventListener('load', changed, true);
  addEventListener('scroll', changed, true);
  addEventListener('transitionend', changed, true);
  addEventListener('animationend', changed, true);
  addEventListener('lazywolf-chart-paint', changed, true);
})()`

// A canvas chart can change without any layout or DOM change. A paint
// hint carries no arguments or pixels. The binding that accepts the hint
// stays in the isolated world and coalesces it with ordinary page changes.
const observeChart = `(() => {
  const signal = window.dispatchEvent.bind(window);
  const paint = new Event('lazywolf-chart-paint');
  const after = window.requestAnimationFrame.bind(window);
  let pending = false;
  function changed() {
    if (pending) return;
    pending = true;
    after(() => { pending = false; signal(paint); });
  }
  function watch(type, names) {
    if (!type) return;
    for (const name of names) {
      const desc = Object.getOwnPropertyDescriptor(type.prototype, name);
      if (!desc || typeof desc.value !== 'function' || !desc.configurable) continue;
      const draw = desc.value;
      Object.defineProperty(type.prototype, name, {...desc, value: function(...args) {
        const result = Reflect.apply(draw, this, args);
        if (this.canvas.isConnected) changed();
        return result;
      }});
    }
  }
  watch(window.CanvasRenderingContext2D, ['fill','stroke','fillText','strokeText','fillRect',
    'strokeRect','clearRect','putImageData','drawImage','reset']);
  watch(window.ImageBitmapRenderingContext, ['transferFromImageBitmap']);
  for (const gl of [window.WebGLRenderingContext, window.WebGL2RenderingContext]) {
    watch(gl, ['clear','drawArrays','drawElements','drawArraysInstanced','drawElementsInstanced','blitFramebuffer']);
  }
})();`

func (p *pipe) watch(session string) error {
	const world = "lazywolf-paint"
	for _, cmd := range []struct {
		method string
		params obj
	}{
		{"Runtime.enable", nil},
		{"Runtime.addBinding", obj{"name": "lazywolfChanged", "executionContextName": world}},
		{"Page.addScriptToEvaluateOnNewDocument", obj{"source": observe, "worldName": world, "runImmediately": true}},
	} {
		if _, err := p.send(session, cmd.method, cmd.params); err != nil {
			return err
		}
	}
	return nil
}

func (d *livePage) changed(m response) error {
	var call struct{ Name, Payload string }
	if json.Unmarshal(m.Params, &call) != nil || call.Name != "lazywolfChanged" || call.Payload != "paint" {
		return errBrowser
	}
	select {
	case d.changes <- struct{}{}:
	default:
	}
	return nil
}

// ErrRevoked from a resource load invalidates the entire surface. Ordinary
// failures (for example a missing icon) affect only the requested resource.
type ResourceLoader func(ctx context.Context, path, kind string) (media string, body []byte, err error)

type asset struct {
	session, id, media string
	data               []byte
}

type event struct {
	msg   response
	asset *asset
	err   error
}

// One owner serializes all CDP writes, frame checks and input. The reader
// and bounded broker jobs deliver events even while the viewer is idle.
type livePage struct {
	documentURL string
	ctx         context.Context
	cancel      context.CancelFunc
	load        ResourceLoader
	events      chan event
	commands    chan func()
	changes     chan struct{}
	done        chan struct{}
	workers     sync.WaitGroup
	revoked     atomic.Bool
	requests    int
	dashboard   bool
	refilled    time.Time
	document    []byte
}

type liveWindow struct {
	*livePage
	core *Surface
}

// Preserve the final path so relative assets resolve as they did on the
// device. Never expose the real origin, fragment or query to Chromium.
func OpenDynamicAt(parent context.Context, v homebrowser.Viewport, page []byte, load ResourceLoader, path string, dashboard bool) (homebrowser.Surface, error) {
	if parent == nil || load == nil || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") || len(path) > 4096 {
		return nil, homebrowser.ErrInvalidSession
	}
	if path == "/" {
		path = "/site" // keep the document distinct from the trusted wrapper
	}
	documentURL := isolatedURL + path[1:]
	policy, err := homebrowser.NewPolicy(documentURL)
	if err != nil || policy.StartURL() != documentURL {
		return nil, homebrowser.ErrInvalidSession
	}
	ctx, cancel := context.WithCancel(parent)
	d := &livePage{
		documentURL: documentURL, dashboard: dashboard,
		ctx: ctx, cancel: cancel, load: load, events: make(chan event), commands: make(chan func()),
		changes: make(chan struct{}, 1), done: make(chan struct{}),
	}
	s, err := open(ctx, v, page, d)
	if err != nil {
		cancel()
		d.workers.Wait()
		clear(d.document)
		return nil, err
	}
	w := &liveWindow{livePage: d, core: s}
	go w.run()
	return w, nil
}

func (d *livePage) read(p *pipe) {
	defer d.workers.Done()
	for {
		m, err := p.receive()
		select {
		case d.events <- event{msg: m, err: err}:
		case <-d.ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

func (p *pipe) message() (response, error) {
	if p.dynamic == nil {
		return p.receive()
	}
	select {
	case e := <-p.dynamic.events:
		return p.unpack(e)
	case <-p.dynamic.ctx.Done():
		return response{}, errBrowser
	}
}

func (p *pipe) unpack(e event) (response, error) {
	if e.asset != nil {
		return response{}, p.reply(e.asset)
	}
	return e.msg, e.err
}

func (w *liveWindow) run() {
	defer close(w.done)
	defer close(w.changes)
	defer func() { clear(w.document) }()
	defer w.workers.Wait()
	defer w.core.Close()
	defer w.cancel()
	for {
		select {
		case <-w.ctx.Done():
			return
		case execute := <-w.commands:
			execute()
		case e := <-w.events:
			m, err := w.core.unpack(e)
			if err != nil || w.core.event(m) != nil {
				return
			}
		}
	}
}

func (w *liveWindow) Changes() <-chan struct{} { return w.changes }

func (w *liveWindow) do(ctx context.Context, action func() error) error {
	done := make(chan error, 1)
	select {
	case <-w.ctx.Done():
		return errBrowser
	case <-ctx.Done():
		return ctx.Err()
	case w.commands <- func() {
		err := action()
		done <- err
		if err != nil {
			w.cancel()
		}
	}:
		return <-done
	}
}

func (w *liveWindow) Apply(ctx context.Context, in homebrowser.Input) error {
	if w.dashboard && in.Kind != "scroll" {
		return homebrowser.ErrInvalidInput
	}
	return w.do(ctx, func() error { return w.core.Apply(ctx, in) })
}

func (w *liveWindow) Snapshot(ctx context.Context) (image []byte, err error) {
	err = w.do(ctx, func() error {
		var captureErr error
		image, captureErr = w.core.Snapshot(ctx)
		return captureErr
	})
	if w.revoked.Load() {
		clear(image)
		return nil, homebrowser.ErrRevoked
	}
	return
}

func (w *liveWindow) Close() error {
	w.cancel()
	<-w.done
	err := w.core.Close()
	// All resource jobs have joined. Report a late revocation even when
	// the final capture already returned to the local caller or worker.
	if w.revoked.Load() {
		return errors.Join(homebrowser.ErrRevoked, err)
	}
	return err
}

func (w *liveWindow) ProfileRemoved() bool { return w.core.ProfileRemoved() }

// Bound bursts like legacy windows, but let a dashboard receive updates
// throughout its lease. Charge on arrival; no refill goroutine or polling.
// The origin's byte budget and concurrency limit apply independently.
func (d *livePage) admitResource(now time.Time) bool {
	if d.dashboard {
		const interval = time.Second / 2
		if d.refilled.IsZero() {
			d.refilled = now
		}
		if n := now.Sub(d.refilled) / interval; n > 0 {
			d.requests = max(0, d.requests-int(n))
			d.refilled = d.refilled.Add(n * interval)
		}
	}
	d.requests++
	return d.requests <= 128
}

func (p *pipe) resource(session, id, method, raw, kind string) error {
	d := p.dynamic
	a := &asset{session: session, id: id}
	tail, ok := strings.CutPrefix(raw, isolatedURL)
	if !d.admitResource(time.Now()) {
		return errBrowser
	}
	if !ok || method != "GET" || len(tail) >= 4096 {
		return p.reply(a)
	}
	d.workers.Add(1)
	go func() {
		defer d.workers.Done()
		media, data, err := d.load(d.ctx, "/"+tail, kind)
		if errors.Is(err, homebrowser.ErrRevoked) {
			d.revoked.Store(true)
			d.cancel()
			clear(data)
			return
		}
		if err == nil {
			a.media, a.data = media, data
		}
		select {
		case d.events <- event{asset: a}:
		case <-d.ctx.Done():
			clear(data)
		}
	}()
	return nil
}

func (p *pipe) reply(a *asset) error {
	if len(a.data) == 0 {
		_, err := p.send(a.session, "Fetch.failRequest", obj{"requestId": a.id, "errorReason": "BlockedByClient"})
		return err
	}
	defer clear(a.data)
	_, err := p.send(a.session, "Fetch.fulfillRequest", obj{"requestId": a.id, "responseCode": 200,
		"responseHeaders": []obj{
			{"name": "Content-Type", "value": a.media},
			{"name": "X-Content-Type-Options", "value": "nosniff"},
			{"name": "Access-Control-Allow-Origin", "value": "null"},
			{"name": "Cache-Control", "value": "no-store"},
		},
		"body": base64.StdEncoding.EncodeToString(a.data)})
	return err
}

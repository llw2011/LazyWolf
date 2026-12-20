//go:build windows

package browserhost

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/homebrowser"
)

func TestDashboardCanvasRepaint(t *testing.T) {
	requireRenderer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	ready, release := make(chan struct{}, 1), make(chan struct{})
	p := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<!doctype html><style>*{margin:0}canvas{width:100vw;height:100vh}</style>
<canvas width="320" height="240"></canvas><script>
const c=document.querySelector('canvas').getContext('2d');
function draw(color){c.fillStyle=color;c.fillRect(0,0,320,240)}
draw('red');
fetch('/stats').then(r=>r.json()).then(state=>draw(state.color));
</script>`)
		case "/stats":
			ready <- struct{}{}
			select {
			case <-r.Context().Done():
				return
			case <-release:
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"color":"lime"}`)
		default:
			t.Error("unexpected dashboard request")
			w.WriteHeader(404)
		}
	})
	board, err := homebrowser.NewDashboardPolicy(p.StartURL())
	if err != nil {
		t.Fatal(err)
	}
	v, err := openDynamic(ctx, board, homebrowser.Viewport{Width: 480, Height: 320})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if v.Apply(ctx, homebrowser.Input{Kind: "tap", X: 2, Y: 3}) != homebrowser.ErrInvalidInput {
		t.Fatal("dashboard accepted a click")
	}
	color := func() (uint32, uint32) {
		t.Helper()
		data, err := v.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r, g, _, _ := img.At(150, 120).RGBA()
		return r, g
	}
	if r, g := color(); r != 65535 || g != 0 {
		t.Fatal("missing initial chart", r, g)
	}
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("no chart data request")
	}
	changes := v.(homebrowser.ChangingSurface).Changes()
	// Drain startup invalidations. An idle canvas must not generate frames.
	idle := func() {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case _, ok := <-changes:
				if !ok {
					t.Fatal("window closed")
				}
				color()
			case <-time.After(500 * time.Millisecond):
				return
			case <-deadline:
				t.Fatal("idle page kept generating repaints")
			}
		}
	}
	idle()
	close(release)
	select {
	case _, ok := <-changes:
		if !ok {
			t.Fatal("page closed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no repaint on canvas-only update")
	}
	if r, g := color(); r != 0 || g != 65535 {
		t.Fatal("chart did not update", r, g)
	}
	idle()
}

func TestBrowserWindowDynamic(t *testing.T) {
	requireRenderer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	var unexpected, script, css, api atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	other := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		unexpected.Add(1)
		http.Error(w, "wrong origin", 403)
	})
	p := dynamicFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Referer") != "" || r.Header.Get("Origin") != "" {
			unexpected.Add(1)
		}
		switch r.RequestURI {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Set-Cookie", "unused=yes")
			fmt.Fprint(w, `<!doctype html><link rel="stylesheet" href="/theme.css">
<button>更新</button><input autocomplete="off"><script src="/view.js"></script>`)
		case "/theme.css":
			css.Add(1)
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, `body { margin:0; background:rgb(27,30,35) } button,input { display:block; height:100px; width:200px; font-size:18px }`)
		case "/view.js":
			script.Add(1)
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `document.querySelector('button').onclick = async () => {
  if (origin !== 'null' || window === top || typeof WebSocket !== 'undefined' ||
      typeof RTCPeerConnection !== 'undefined' || typeof document.execCommand !== 'undefined') return;
  const checks = await Promise.allSettled([fetch('%s'), fetch('/write',{method:'POST'}), fetch('/redirect'), fetch('/download')]);
  if (checks.some(check => check.status !== 'rejected')) return;
  const response = await fetch('/state.json?q=' + encodeURIComponent(document.querySelector('input').value));
  const state = await response.json();
  setTimeout(() => document.body.style.background = state.color, 280);
}`, other.StartURL())
		case "/redirect":
			http.Redirect(w, r, other.StartURL(), http.StatusFound)
		case "/download":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Disposition", "attachment")
			fmt.Fprint(w, "{}")
		case "/state.json?q=%E6%B5%B7%E8%BE%B9":
			api.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"color":"rgb(1,153,102)"}`)
		default:
			unexpected.Add(1)
			http.Error(w, "unexpected", 404)
		}
	})
	win, err := openDynamic(ctx, p, homebrowser.Viewport{Width: 390, Height: 780})
	if err != nil {
		t.Fatal(err)
	}
	defer win.Close()
	changes := win.(homebrowser.ChangingSurface).Changes()
	color := func() [3]uint32 {
		t.Helper()
		data, err := win.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r, g, b, _ := img.At(240, 400).RGBA()
		return [3]uint32{r >> 8, g >> 8, b >> 8}
	}
	if got := color(); got != [3]uint32{27, 30, 35} || script.Load() != 1 || css.Load() != 1 {
		t.Fatal("missing external stylesheet or script", got, css.Load(), script.Load())
	}
	for _, gesture := range []homebrowser.Input{
		{Kind: "tap", X: 65, Y: 150},
		{Kind: "text", Text: "海边"},
		{Kind: "tap", X: 65, Y: 50},
	} {
		if err := win.Apply(ctx, gesture); err != nil {
			t.Fatal(err)
		}
		if _, err := win.Snapshot(ctx); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no asynchronous request after tap", unexpected.Load())
	}
	if got := color(); got != [3]uint32{27, 30, 35} {
		t.Fatal("unexpected change before API reply", got)
	}
	close(release)
	timeout := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-changes:
			if !ok {
				t.Fatal("window ended before repaint")
			}
			if color() != [3]uint32{1, 153, 102} {
				continue
			}
		case <-timeout:
			t.Fatal("no event-driven repaint after delayed API response")
		}
		break
	}
	if err := win.Close(); err != nil {
		t.Fatal(err)
	}
	if !win.(interface{ ProfileRemoved() bool }).ProfileRemoved() || unexpected.Load() != 0 || api.Load() != 1 {
		t.Fatal("profile retained or unexpected request", unexpected.Load(), api.Load())
	}
	t.Log("isolated CSS/JS, tap, Chinese input, delayed JSON GET and repaint passed; cross-origin, POST, redirect and attachment denied; profile removed")
}

// Exercise a real window over the same private worker protocol as the
// service. Closing the service end while a page awaits an API must both
// cancel that request and retire the profile, without another viewer input.
func TestBrowserWindowDynamicWorkerCancel(t *testing.T) {
	requireRenderer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	started := make(chan struct{}, 1)
	disconnected := make(chan struct{}, 1)
	p := dynamicFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<body><script>window.addEventListener('load',()=>{document.body.innerText='等待';fetch('/hold')})</script></body>`)
		case "/hold":
			started <- struct{}{}
			select {
			case <-r.Context().Done():
				disconnected <- struct{}{}
			case <-ctx.Done():
			}
		default:
			t.Error("unexpected destination")
		}
	})
	owner, child := net.Pipe()
	result := make(chan error, 1)
	real := make(chan homebrowser.Surface, 1)
	go func() {
		result <- serveWorker(child, func(workerCtx context.Context, policy homebrowser.Policy, size homebrowser.Viewport) (homebrowser.Surface, error) {
			s, err := OpenLocal(workerCtx, policy, size)
			real <- s
			return s, err
		})
	}()
	win, err := openWorker(ctx, p, homebrowser.Viewport{Width: 390, Height: 780}, owner, func() error {
		select {
		case err := <-result:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer win.Close()
	s := <-real
	if _, err := win.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no pending request")
	}
	select {
	case <-win.(homebrowser.ChangingSurface).Changes():
	case <-time.After(2 * time.Second):
		t.Fatal("no worker invalidation")
	}
	closed := make(chan error, 1)
	go func() { closed <- win.Close() }()
	select {
	case <-disconnected:
	case <-time.After(2 * time.Second):
		t.Fatal("origin request outlived worker channel")
	}
	if err := <-closed; err != nil || !s.(interface{ ProfileRemoved() bool }).ProfileRemoved() {
		t.Fatal("worker profile cleanup failed", err)
	}
}

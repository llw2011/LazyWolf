//go:build windows

package browserhost

import (
	"bytes"
	"context"
	"image/png"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/homebrowser"
)

func TestDashboardRenderAssetCertificate(t *testing.T) {
	requireRenderer(t)
	viaWorker := func(ctx context.Context, p homebrowser.Policy, size homebrowser.Viewport) (homebrowser.Surface, error) {
		owner, child := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- serveWorker(child, OpenLocal) }()
		return openWorker(ctx, p, size, owner, func() error {
			select {
			case err := <-done:
				return err
			case <-time.After(8 * time.Second):
				return context.DeadlineExceeded
			}
		})
	}
	for _, tc := range []struct {
		name    string
		open    homebrowser.OpenSurface
		replace bool
	}{
		{"local-replaced", OpenLocal, true},
		{"worker-replaced", viaWorker, true},
		{"worker-missing-script", viaWorker, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			p := dashboardAssetFixture(t, tc.replace)
			data, err := homebrowser.DashboardPNG(ctx, p, tc.open)
			defer clear(data)
			if ctx.Err() != nil || (err != nil) != tc.replace || (len(data) == 0) != tc.replace {
				t.Fatalf("unexpected dashboard result: %d bytes, %v", len(data), err)
			}
		})
	}
}

// The appliance redirects to a subdirectory over a pinned, expired HTTPS
// certificate. A green frame requires both relative assets to load and the
// script to run inside the isolated frame. Exercise the worker handoff too.
func TestBrowserWindowDynamicTLSRedirect(t *testing.T) {
	requireRenderer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var requests atomic.Int32
	now := time.Now()
	start, pin := applianceTLS(t, now.Add(-2*time.Hour), now.Add(-time.Hour), func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.TLS == nil || r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" {
			t.Error("invalid request")
		}
		switch r.RequestURI {
		case "/":
			w.Header().Set("Set-Cookie", "ignored=1")
			http.Redirect(w, r, "/ui/index.html", http.StatusFound)
		case "/ui/index.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html><link rel="stylesheet" href="theme.css"><body><script src="./app.js"></script>`)
		case "/ui/theme.css":
			w.Header().Set("Content-Type", "text/css")
			_, _ = io.WriteString(w, "body.ready { background: rgb(1,153,102) }")
		case "/ui/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, "if(window!==top && window.origin==='null') document.body.className='ready'")
		default:
			t.Error("unexpected asset path")
			w.WriteHeader(404)
		}
	})
	p, err := homebrowser.NewDynamicPolicy(start)
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithCertificateSHA256(pin, true)
	if err != nil {
		t.Fatal(err)
	}
	owner, child := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- serveWorker(child, OpenLocal) }()
	win, err := openWorker(ctx, p, homebrowser.Viewport{Width: 390, Height: 780}, owner, func() error {
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer win.Close()
	data, err := win.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	r, g, b, _ := img.At(240, 400).RGBA()
	if requests.Load() != 4 || r>>8 != 1 || g>>8 != 153 || b>>8 != 102 {
		t.Fatal("HTTPS redirect, relative resources or isolate failed", requests.Load(), r>>8, g>>8, b>>8)
	}
	if err := win.Close(); err != nil {
		t.Fatal(err)
	}
}

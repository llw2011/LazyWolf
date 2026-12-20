//go:build meshlab && windows

package main

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lazywolf/internal/homebrowser"
	"lazywolf/internal/homebrowser/browserhost"
)

// Render only the synthetic loopback site. Never record a user's remote window.
func TestWindowShelfRendering(t *testing.T) {
	if os.Getenv("LAZYWOLF_BROWSER_FIXTURES") != "1" {
		t.Skip("explicitly opt in to the isolated browser lab")
	}
	site, err := startWindowSite(log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer site.close()
	policy, err := homebrowser.NewDynamicPolicy("http://" + site.app.Addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []homebrowser.Viewport{{Width: 360, Height: 645}, {Width: 745, Height: 280}} {
		t.Run(fmt.Sprintf("%dx%d", v.Width, v.Height), func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 22*time.Second)
			defer stop()
			page, err := browserhost.OpenLocal(ctx, policy, v)
			if err != nil {
				t.Fatal(err)
			}
			defer page.Close()
			updates := page.(homebrowser.ChangingSurface).Changes()
			frame := func(name string, top, bottom uint32) {
				t.Helper()
				for {
					raw, err := page.Snapshot(ctx)
					if err != nil {
						t.Fatal(err)
					}
					img, err := png.Decode(bytes.NewReader(raw))
					if err != nil {
						t.Fatal(err)
					}
					sample := func(y int) uint32 {
						r, g, b, _ := img.At(v.Width/8, y).RGBA()
						return r>>8<<16 | g>>8<<8 | b>>8
					}
					a, b := sample(v.Height/10), sample(v.Height*9/10)
					if a == top && (bottom == 0 || b == bottom) {
						dir := filepath.Join("..", "..", "artifacts", "browser-shelf")
						if err := os.MkdirAll(dir, 0700); err != nil {
							t.Fatal(err)
						}
						dest := filepath.Join(dir, fmt.Sprintf("shelf-%d-%s.png", v.Width, name))
						if err := os.WriteFile(dest, raw, 0600); err != nil {
							t.Fatal(err)
						}
						return
					}
					select {
					case _, ok := <-updates:
						if !ok {
							t.Fatal("unexpected end of updates")
						}
					case <-ctx.Done():
						t.Fatalf("no %s frame, markers %06x %06x", name, a, b)
					}
				}
			}
			act := func(input homebrowser.Input) {
				t.Helper()
				if err := page.Apply(ctx, input); err != nil {
					t.Fatal(err)
				}
			}
			frame("start", 0x1976d2, 0)
			act(homebrowser.Input{Kind: "tap", X: v.Width / 2, Y: v.Height * 36 / 100})
			act(homebrowser.Input{Kind: "text", Text: "海边"})
			act(homebrowser.Input{Kind: "tap", X: v.Width / 2, Y: v.Height * 62 / 100})
			frame("result", 0x198754, 0xf58220)
			if site.cross.Load() != 0 {
				t.Fatal("unexpected request to second origin")
			}
		})
	}
}

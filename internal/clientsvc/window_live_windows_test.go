//go:build windows

package clientsvc

import (
	"bytes"
	"context"
	"flag"
	"image/png"
	"os"
	"testing"
	"time"

	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
)

// Opt-in smoke test via the installed desktop service. The operator names
// one already granted window. No session secrets, inputs or new listeners.
// Only the initial image is inspected, in memory, and never persisted.
func TestLiveManagedHomeWindow(t *testing.T) {
	run := flag.Lookup("test.run")
	name := os.Getenv("LAZYWOLF_TEST_WINDOW_NAME")
	if run == nil || run.Value.String() != "^TestLiveManagedHomeWindow$" || os.Getenv("LAZYWOLF_CHECK_LIVE_WINDOW") != "1" || name == "" {
		t.Skip("requires explicit local service and window selection")
	}
	view, err := CurrentDesktop()
	if err != nil || view.NeedsUpdate || view.Phase != "已连接" {
		t.Fatal("desktop unavailable")
	}
	var service desktop.Service
	for _, s := range view.Services {
		if s.Name == name && s.IsWindow() {
			if service.ID != "" {
				t.Fatal("ambiguous name")
			}
			service = s
		}
	}
	if service.ID == "" {
		t.Fatal("no matching window")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	size := devicecatalog.WindowSize{Width: 1024, Height: 768}
	stream, err := OpenWindow(ctx, view.Profile, view.PID, service, size)
	if err != nil {
		t.Fatal("window open failed", err)
	}
	defer stream.Close()
	frame, err := stream.ReadMessage()
	if err != nil {
		t.Fatal("missing first frame")
	}
	defer clear(frame)
	img, err := png.Decode(bytes.NewReader(frame))
	if err != nil || img.Bounds().Dx() != size.Width || img.Bounds().Dy() != size.Height {
		t.Fatal("invalid first frame")
	}
	var ink int
	colors := make(map[uint32]bool)
	for y := 0; y < size.Height; y += 3 {
		for x := 0; x < size.Width; x += 3 {
			r, g, b, _ := img.At(x, y).RGBA()
			if min(r, g, b) < 0xe000 {
				ink++
			}
			colors[(r>>8)<<16|(g>>8)<<8|(b>>8)] = true
		}
	}
	t.Logf("service %s received %dx%d first frame, %d bytes, %d non-white samples, %d colors", view.Version, size.Width, size.Height, len(frame), ink, len(colors))
	if ink < 100 || len(colors) < 16 {
		t.Fatal("first frame may be blank")
	}
}

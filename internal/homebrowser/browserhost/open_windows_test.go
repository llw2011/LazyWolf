//go:build windows

package browserhost

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"image/png"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/homebrowser"
	"lazywolf/internal/homebrowser/internal/singlepage"
)

// The origin is a real, separate HTTP listener. The renderer must use only
// the supplied document, even when page code asks for an extra resource.
func TestBrowserWindowFromHost(t *testing.T) {
	requireRenderer(t)

	var hits atomic.Int32
	p := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><style>body{margin:0;background:#fff}button{height:100px;width:200px}</style>
<button onclick="document.body.style.background='rgb(1, 153, 102)'">点一下</button>
<script>
 if (window.origin==='null' && window.parent!==window && typeof RTCPeerConnection==='undefined' && typeof WebSocket==='undefined' && typeof document.execCommand==='undefined') document.body.dataset.isolated='yes';
 fetch('http://%s/extra').catch(()=>document.body.dataset.denied='yes');
 </script>`, r.Host)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	v := homebrowser.Viewport{Width: 390, Height: 780}
	win, err := Open(ctx, p, v)
	if err != nil {
		t.Fatal(err)
	}
	defer win.Close()
	s := win.(*singlepage.Surface)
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
	if c := color(); c != [3]uint32{255, 255, 255} {
		t.Fatal("wrong initial frame", c)
	}
	if !s.CheckFixture(`document.body.dataset.isolated==='yes' && document.body.dataset.denied==='yes'`) {
		t.Fatal("single-document isolation failed")
	}
	if err := win.Apply(ctx, homebrowser.Input{Kind: "tap", X: 65, Y: 50}); err != nil {
		t.Fatal(err)
	}
	if c := color(); c != [3]uint32{1, 153, 102} {
		t.Fatal("button had no visible effect", c)
	}
	cancel()
	if err := win.Close(); err != nil {
		t.Fatal(err)
	}
	if !s.ProfileRemoved() || hits.Load() != 1 {
		t.Fatal("profile retained or extra request observed", hits.Load())
	}
	t.Log("one loopback GET, opaque page; secondary fetch denied, tap changed pixels, profile removed")
}

func requireRenderer(t *testing.T) {
	t.Helper()
	run := flag.Lookup("test.run")
	if run == nil || run.Value.String() == "" || os.Getenv("LAZYWOLF_BROWSER_FIXTURES") != "1" {
		t.Skip("explicit isolated browser test only")
	}
	if !Available() {
		t.Fatal("requires a supported non-elevated Windows desktop")
	}

}

func TestBrowserWindowAbort(t *testing.T) {
	requireRenderer(t)
	p := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<body><iframe srcdoc="additional frame"></iframe></body>`))
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	win, err := Open(ctx, p, homebrowser.Viewport{Width: 390, Height: 780})
	if err != nil {
		t.Fatal(err)
	}
	defer win.Close()
	if _, err = win.Snapshot(ctx); err == nil {
		t.Fatal("nested document accepted")
	}
	cancel()
	if err := win.Close(); err != nil {
		t.Fatal(err)
	}
	if !win.(*singlepage.Surface).ProfileRemoved() {
		t.Fatal("failed session left a profile")
	}
}

//go:build windows

package browserlab

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"image/png"
	"os"
	"testing"
	"time"

	"lazywolf/internal/homebrowser"
	"lazywolf/internal/homebrowser/internal/singlepage"
)

func enable(t *testing.T) {
	t.Helper()
	run := flag.Lookup("test.run")
	if run == nil || run.Value.String() == "" || os.Getenv("LAZYWOLF_BROWSER_FIXTURES") != "1" {
		t.Skip("requires explicit isolated browser lab")
	}
}

func TestBrowserWindowPipe(t *testing.T) {
	enable(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	p, err := homebrowser.NewPolicy(demo)
	if err != nil {
		t.Fatal(err)
	}
	v := homebrowser.Viewport{Width: 390, Height: 780}
	s, err := Open(ctx, p, v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil || img.Bounds().Dx() != v.Width || img.Bounds().Dy() != v.Height {
		t.Fatal("incorrect frame", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if !s.(*singlepage.Surface).ProfileRemoved() {
		t.Fatal("profile left behind")
	}
	t.Logf("rendered %dx%d private window and removed profile", v.Width, v.Height)
}

func TestBrowserWindowRequiresBuiltInShelf(t *testing.T) {
	for _, u := range []string{"https://other.invalid/", "https://shelf.invalid/other", "https://shelf.invalid/?a=b"} {
		p, err := homebrowser.NewPolicy(u)
		if err != nil {
			t.Fatal(err)
		}
		s, err := Open(t.Context(), p, homebrowser.Viewport{Width: 390, Height: 780})
		if s != nil || !errors.Is(err, homebrowser.ErrInvalidSession) {
			t.Fatal("unexpected destination allowed")
		}
	}
}

func TestBrowserWindowControls(t *testing.T) {
	enable(t)
	p, err := homebrowser.NewPolicy(demo)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []homebrowser.Viewport{{Width: 390, Height: 780}, {Width: 780, Height: 390}} {
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		browser, err := Open(ctx, p, v)
		if err != nil {
			t.Fatal(err)
		}
		defer browser.Close()
		s := browser.(*singlepage.Surface)
		render := func() {
			t.Helper()
			data, err := s.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			img, err := png.Decode(bytes.NewReader(data))
			if err != nil || img.Bounds().Dx() != v.Width || img.Bounds().Dy() != v.Height {
				t.Fatal("wrong window size", err)
			}
		}
		input := func(event homebrowser.Input) {
			t.Helper()
			if err := s.Apply(ctx, event); err != nil {
				t.Fatal(err)
			}
			render()
		}
		check := func(expression string) {
			t.Helper()
			if !s.CheckFixture(expression) {
				t.Fatal("fixture state mismatch")
			}
		}
		render()
		check(`document.querySelector("input").value==="" && document.querySelectorAll("article:not([hidden])").length===6`)
		input(homebrowser.Input{Kind: "tap", X: 108, Y: 215})
		input(homebrowser.Input{Kind: "text", Text: "海边书"})
		input(homebrowser.Input{Kind: "backspace"})
		check(`document.querySelector("input").value==="海边"`)
		input(homebrowser.Input{Kind: "tap", X: v.Width - 70, Y: 215})
		if err := CheckSearch(s); err != nil {
			t.Fatal(err)
		}
		if v.Width > v.Height {
			input(homebrowser.Input{Kind: "scroll", X: 165, Y: 330, Delta: 90})
			check("window.scrollY>0")
		}
		cancel()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if !s.ProfileRemoved() {
			t.Fatal("session cleanup failed")
		}
		t.Logf("%dx%d: fresh profile, gestures, Chinese text and filtered titles verified", v.Width, v.Height)
	}
}

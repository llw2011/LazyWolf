package homebrowser

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestViewportBounds(t *testing.T) {
	for _, v := range []Viewport{{Width: 240, Height: 240}, {Width: 1080, Height: 1920}, {Width: 1920, Height: 1080}, {Width: 360, Height: 800}} {
		if !v.Valid() {
			t.Errorf("rejected valid viewport %+v", v)
		}
	}
	for _, v := range []Viewport{{}, {Width: 239, Height: 240}, {Width: 300, Height: -1}, {Width: 1921, Height: 240}, {Width: 240, Height: 1921}, {Width: 1081, Height: 1920}, {Width: 1 << 30, Height: 1 << 30}} {
		if v.Valid() || (Input{Kind: "backspace"}).Valid(v) {
			t.Errorf("accepted invalid viewport %+v", v)
		}
	}
}

func TestInputRoundTrip(t *testing.T) {
	v := Viewport{Width: 360, Height: 800}
	for _, action := range []Input{
		{Kind: "tap"}, {Kind: "tap", X: 359, Y: 799},
		{Kind: "scroll", Delta: -1920}, {Kind: "scroll", X: 1, Y: 7, Delta: 1920},
		{Kind: "text", Text: "你好 👩‍💻"}, {Kind: "text", Text: strings.Repeat("🐺", 256)},
		{Kind: "backspace"},
	} {
		data, err := json.Marshal(action)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecodeInput(data, v); err != nil || got != action {
			t.Errorf("round trip %s: %+v (%v)", action.Kind, got, err)
		}
	}
	in, err := DecodeInput([]byte(` {"text":"\ud83d\udc3a", "kind":"text"} `), v)
	if err != nil || in.Text != "🐺" {
		t.Fatal("valid surrogate pair rejected")
	}
}

func TestInputRejectsAmbiguousOrUnsafeActions(t *testing.T) {
	v := Viewport{Width: 360, Height: 800}
	for _, data := range []string{
		``, `[]`, `null`, `{}`, `{"kind":"tap",`,
		`{"kind":"backspace"}{}`, `{"kind":"backspace"} false`,
		`{"kind":"tap","x":1}`, `{"kind":"tap","x":null,"y":0}`,
		`{"kind":"tap","x":"0","y":0}`, `{"kind":"tap","x":0.0,"y":1}`,
		`{"kind":"tap","x":1e0,"y":0}`, `{"kind":"tap","x":true,"y":1}`,
		`{"kind":"tap","x":[],"y":0}`, `{"kind":"tap","x":0,"y":0,"extra":0}`,
		`{"kind":"tap","x":0,"y":0,"delta":0}`, `{"kind":"tap","x":0,"y":0,"text":""}`,
		`{"kind":"tap","x":0,"x":1,"y":7}`, `{"kind":"tap","x":0,"\u0078":1,"y":7}`,
		`{"Kind":"tap","x":1,"y":2}`, `{"kind":"tap","X":1,"y":2}`,
		`{"kind":"tap","x":0,"y":0,"kind":"tap"}`,
		`{"kind":"tap","x":-1,"y":0}`, `{"kind":"tap","x":360,"y":0}`,
		`{"kind":"tap","x":0,"y":800}`, `{"kind":"tap","x":0,"y":9223372036854775808}`,
		`{"kind":"scroll","x":1,"y":1,"delta":0}`, `{"kind":"scroll","x":1,"y":1,"delta":1921}`,
		`{"kind":"scroll","x":1,"y":1,"delta":-1921}`, `{"kind":"scroll","x":0,"y":0}`,
		`{"kind":"text","text":""}`, `{"kind":"text","text":"\n"}`, `{"kind":"text","text":"\u001b"}`,
		`{"kind":"text","text":"\u202e"}`, `{"kind":"text","text":"\ud83d"}`,
		`{"kind":"text","text":"\udc3a"}`, `{"kind":"text","text":"\u0000"}`,
		`{"kind":"text","text":"` + "\xff" + `"}`,
		`{"kind":"text","text":"` + strings.Repeat("汉", 257) + `"}`,
		`{"kind":"backspace","x":0}`, `{"kind":"backspace","ctrl":true}`,
		`{"kind":"keydown"}`, `{"kind":"navigate"}`, `{"kind":"paste"}`,
		strings.Repeat(" ", maxInputBytes) + `{"kind":"backspace"}`,
	} {
		if got, err := DecodeInput([]byte(data), v); !errors.Is(err, ErrInvalidInput) || got != (Input{}) {
			t.Errorf("accepted %.80q", data)
		}
	}
}

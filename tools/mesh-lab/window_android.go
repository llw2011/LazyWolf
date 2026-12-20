//go:build meshlab && android

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"image"
	"image/draw"
	"image/png"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/mobile/lwmobile"
)

var labScreen = devicecatalog.WindowSize{Width: 390, Height: 780}

func windowEntry([]string) (int, bool) { return 0, false }

type demoReceiver struct {
	frames chan []byte
	closed chan string
}

func (r *demoReceiver) OnFrame(png []byte)   { r.frames <- bytes.Clone(png) }
func (r *demoReceiver) OnUpdate([]byte)      {} // Original fixture exercises a static publication.
func (r *demoReceiver) OnClosed(code string) { r.closed <- code }

// Use the exact same mobile WebSocket and gesture methods as the signed APK.
// The USB control socket carries milestones only, never a page or a gesture.
func checkMobileWindow(control purposeControl, profile string, key []byte, id string) error {
	defer clear(key)
	r := &demoReceiver{make(chan []byte, 1), make(chan string, 1)}
	w, err := lwmobile.OpenHomeWindow(profile, key, id, int32(labScreen.Width), int32(labScreen.Height), r)
	if err != nil {
		return errors.New("mobile window refused")
	}
	defer w.Close()
	actions := []devicecatalog.WindowInput{
		{Kind: "tap", X: 108, Y: 215},
		{Kind: "text", Text: "海边"},
		{Kind: "tap", X: 313, Y: 215},
	}
	var first, previous [32]byte
	for i := 0; i <= len(actions); i++ {
		select {
		case raw := <-r.frames:
			digest, e := readLabImage(raw, i)
			if e != nil {
				return e
			}
			if i == 0 {
				first = digest
			}
			if i >= 2 && (digest == first || digest == previous) {
				return errors.New("unchanged text or result")
			}
			previous = digest
		case <-r.closed:
			return errors.New("window closed before result")
		case <-time.After(12 * time.Second):
			return errors.New("no mobile frame")
		}
		if i < len(actions) {
			body, e := json.Marshal(actions[i])
			if e != nil || w.Send(string(body)) != nil {
				return errors.New("gesture rejected")
			}
		}
	}
	note("mobile API: four 390x780 images, Chinese text and filtered rows verified")
	if control.send("searched", nil) != nil {
		return errUSB
	}
	select {
	case status := <-r.closed:
		if status != "disconnected" {
			return errors.New("unexpected close result")
		}
		note("production WebSocket closed after grant removal")
		return nil
	case <-r.frames:
		return errors.New("unexpected frame on revoke")
	case <-time.After(10 * time.Second):
		return errors.New("window survived revocation")
	}
}

func readLabImage(raw []byte, step int) ([32]byte, error) {
	var zero [32]byte
	defer clear(raw)
	cfg, err := png.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width != labScreen.Width || cfg.Height != labScreen.Height {
		return zero, errors.New("invalid frame")
	}
	b := bytes.NewReader(raw)
	img, err := png.Decode(b)
	if err != nil || b.Len() != 0 {
		return zero, errors.New("invalid frame")
	}
	// Compare actual pixels, not PNG metadata or compression differences.
	pixels := image.NewRGBA(img.Bounds())
	defer clear(pixels.Pix)
	draw.Draw(pixels, pixels.Bounds(), img, img.Bounds().Min, draw.Src)
	// A focus ring or a blinking caret must not pass for search results.
	// Both top cards stay visible, the filtered second row becomes empty.
	blank := pixels.RGBAAt(10, 620)
	firstRow := pixels.RGBAAt(120, 400) != blank && pixels.RGBAAt(270, 400) != blank
	emptyRow := pixels.RGBAAt(120, 620) == blank && pixels.RGBAAt(270, 620) == blank
	if !firstRow || emptyRow != (step == 3) {
		return zero, errors.New("unexpected visible book rows")
	}
	sum := sha256.Sum256(raw)
	note("decoded demo PNG sha256 prefix=%x", sum[:8])
	return sha256.Sum256(pixels.Pix), nil
}

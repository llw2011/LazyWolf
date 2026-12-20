//go:build windows

package main

import (
	"bytes"
	"image"
	"image/png"

	"lazywolf/internal/console"
)

// Only this process owns these pixels. No PNG or image is persisted or returned
// through clipboard, stdout or a UI automation channel.
func makePixels(claim []byte) ([]byte, int, error) {
	if validateClaim(claim) != nil {
		return nil, 0, errInput
	}
	encoded, err := console.DefaultQR.EncodePNG(claim)
	if err != nil {
		return nil, 0, errInput
	}
	defer clear(encoded)
	img, err := png.Decode(bytes.NewReader(encoded))
	if err != nil {
		return nil, 0, errInput
	}
	// This encoder currently returns an indexed image. Clear its accessible
	// backing buffer too; library/runtime/internal copies are not guaranteed erased.
	if p, ok := img.(*image.Paletted); ok {
		defer clear(p.Pix)
	}
	bounds := img.Bounds()
	n := bounds.Dx()
	if n < 48 || n > 768 || bounds.Dy() != n {
		return nil, 0, errInput
	}
	pixels := make([]byte, n*n*4)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			r, g, b, a := img.At(bounds.Min.X+x, bounds.Min.Y+y).RGBA()
			if a != 65535 || r != g || g != b || (r != 0 && r != 65535) {
				clear(pixels)
				return nil, 0, errInput
			}
			i := (y*n + x) * 4
			pixels[i], pixels[i+1], pixels[i+2], pixels[i+3] = byte(b>>8), byte(g>>8), byte(r>>8), 255
		}
	}
	return pixels, n, nil
}

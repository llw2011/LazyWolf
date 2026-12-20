package console

import (
	"errors"
	"fmt"
	"unsafe"

	qrcode "github.com/skip2/go-qrcode"
)

// DefaultQR renders the config with github.com/skip2/go-qrcode (MIT, pure
// Go, no dependencies of its own).
//
// Size: a LazyWolf client config is about 340 bytes, up to about 590
// with a 253-character endpoint host name. Error correction Medium (15%)
// keeps that at QR version 13-19 (69-93 modules), which phone cameras
// read off a screen; a config that would need more than version
// MaxQRVersion at Medium is tried at Low (7%), and beyond that the
// console shows the config text only. A screen is not a damaged label,
// so the higher levels (Q, H) would only make the code denser.
var DefaultQR QREncoder = GoQR{Level: qrcode.Medium, Fallback: qrcode.Low, ModulePixels: 6}

// MaxQRVersion is the densest QR code DefaultQR produces (97x97 modules).
const MaxQRVersion = 20

// ErrQRTooLarge is returned when the config does not fit MaxQRVersion.
var ErrQRTooLarge = errors.New("config too long for a readable QR code; use the config text")

// GoQR is a QREncoder backed by go-qrcode.
type GoQR struct {
	Level, Fallback qrcode.RecoveryLevel
	ModulePixels    int // PNG pixels per module (a 4-module quiet zone is included)
}

// EncodePNG renders text as a black-on-white PNG.
//
// go-qrcode takes a string; the text is passed as a zero-copy view so no
// unwipeable copy of the private key is made here (the library keeps no
// reference after returning; its internal bit buffers are garbage the
// caller cannot reach). The caller wipes text after the response.
func (g GoQR) EncodePNG(text []byte) (png []byte, err error) {
	if len(text) == 0 {
		return nil, errors.New("empty QR content")
	}
	defer func() {
		// go-qrcode panics only on internal bugs; never on content.
		if recover() != nil {
			png, err = nil, errors.New("QR encoder failed")
		}
	}()
	s := unsafe.String(&text[0], len(text))
	for _, lvl := range []qrcode.RecoveryLevel{g.Level, g.Fallback} {
		q, err := qrcode.New(s, lvl)
		if err != nil {
			return nil, ErrQRTooLarge
		}
		if q.VersionNumber > MaxQRVersion {
			continue
		}
		px := g.ModulePixels
		if px <= 0 {
			px = 6
		}
		png, err := q.PNG(-px)
		if err != nil {
			return nil, fmt.Errorf("QR PNG: %w", err)
		}
		return png, nil
	}
	return nil, ErrQRTooLarge
}

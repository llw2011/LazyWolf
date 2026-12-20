//go:build meshlab && (windows || android)

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"time"
)

const purposeHomeApp = "Home lab"

func (o *options) purposeWorkApp() string {
	if o.window {
		return "Isolated window lab"
	}
	return "Office lab"
}

// A single ADB reverse. The first connection only carries authenticated
// milestones, including the ephemeral public certificate pin. All further
// connections use the real pinned HTTPS and service stream protocols.
type purposeControl struct {
	net.Conn
	o *options
}

func (c purposeControl) send(label string, payload []byte) error {
	b := append([]byte(nil), payload...)
	b = append(b, c.o.mac("purpose-v1/"+label, payload)...)
	defer clear(b)
	c.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if n, err := c.Write(b); err != nil || n != len(b) {
		return errUSB
	}
	return nil
}

func (c purposeControl) expect(label string, payload []byte) error {
	b := make([]byte, len(payload)+sha256.Size)
	defer clear(b)
	c.SetReadDeadline(time.Now().Add(25 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil || !hmac.Equal(b[len(payload):], c.o.mac("purpose-v1/"+label, b[:len(payload)])) {
		return errUSB
	}
	copy(payload, b)
	return nil
}

// Only a one-time claim token for this isolated server. Never send it over
// the control connection or store any invitation on either filesystem.
func (o *options) purposeToken(pin string) string {
	b := o.mac("purpose-v1/claim", []byte(pin))
	defer clear(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

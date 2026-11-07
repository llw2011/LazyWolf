// Package keys holds WireGuard key types: X25519 private/public keys and
// preshared keys, in the same base64 encoding as `wg genkey`, `wg pubkey`
// and `wg genpsk`.
//
// Secret types (PrivateKey, PresharedKey) never print: String, GoString,
// Format (every verb) and LogValue all yield "[redacted]", and JSON/text
// marshaling is refused so they cannot leak into state.json or logs by
// accident. Their encoded form is only available as []byte through
// AppendBase64, so callers can zero it after use. PublicKey is public and
// prints as base64.
package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
)

// Len is the length of every WireGuard key in bytes.
const Len = 32

const redacted = "[redacted]"

// ErrBadKey reports a value that is not the canonical base64 of exactly 32
// bytes. The value itself is never included in errors.
var ErrBadKey = errors.New("not a WireGuard key (canonical base64 of 32 bytes)")

// strictB64 rejects encodings whose unused trailing bits are non-zero, so
// every key has exactly one accepted spelling.
var strictB64 = base64.StdEncoding.Strict()

// encLen is the length of the canonical encoding of a key (44 characters).
var encLen = base64.StdEncoding.EncodedLen(Len)

var errNoMarshal = errors.New("keys: refusing to marshal secret key material")

// PrivateKey is an X25519 private key.
type PrivateKey [Len]byte

// PublicKey is an X25519 public key.
type PublicKey [Len]byte

// PresharedKey is a WireGuard preshared key (32 random bytes).
type PresharedKey [Len]byte

// Clamp applies the X25519 scalar clamping that `wg genkey` applies to the
// keys it outputs (RFC 7748 §5). It does not change the derived public key.
func Clamp(k *[Len]byte) {
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
}

// NewPrivateKey generates a private key with crypto/ecdh and stores it
// clamped, exactly like `wg genkey`.
func NewPrivateKey() (PrivateKey, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("keys: generate: %w", err)
	}
	b := priv.Bytes() // a copy owned by us
	var k PrivateKey
	copy(k[:], b)
	clear(b)
	Clamp((*[Len]byte)(&k))
	return k, nil
}

// NewPresharedKey returns 32 bytes from crypto/rand, like `wg genpsk`.
func NewPresharedKey() (PresharedKey, error) {
	var k PresharedKey
	if _, err := rand.Read(k[:]); err != nil {
		return PresharedKey{}, fmt.Errorf("keys: generate PSK: %w", err)
	}
	return k, nil
}

// PublicKey derives the public key, like `wg pubkey`: X25519(k, 9) with
// the scalar clamped (crypto/ecdh clamps internally, so clamped and
// unclamped encodings of the same key give the same public key).
func (k *PrivateKey) PublicKey() (PublicKey, error) {
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		return PublicKey{}, fmt.Errorf("keys: %w", err)
	}
	var p PublicKey
	copy(p[:], priv.PublicKey().Bytes())
	return p, nil
}

// IsZero reports whether k is all zeros (unset).
func (k *PrivateKey) IsZero() bool { return isZero(k[:]) }

// IsZero reports whether k is all zeros (unset).
func (k *PresharedKey) IsZero() bool { return isZero(k[:]) }

// IsZero reports whether p is all zeros (unset).
func (p PublicKey) IsZero() bool { return isZero(p[:]) }

// Zero wipes k.
func (k *PrivateKey) Zero() { clear(k[:]) }

// Zero wipes k.
func (k *PresharedKey) Zero() { clear(k[:]) }

// AppendBase64 appends the `wg genkey` encoding of k to dst. The caller
// owns the result and should clear it after use.
func (k *PrivateKey) AppendBase64(dst []byte) []byte {
	return base64.StdEncoding.AppendEncode(dst, k[:])
}

// AppendBase64 appends the `wg genpsk` encoding of k to dst. The caller
// owns the result and should clear it after use.
func (k *PresharedKey) AppendBase64(dst []byte) []byte {
	return base64.StdEncoding.AppendEncode(dst, k[:])
}

// ParsePrivateKey decodes a `wg genkey` style key. The input is not
// modified; the caller may clear it afterwards.
func ParsePrivateKey(b64 []byte) (PrivateKey, error) {
	var k PrivateKey
	return k, decode32((*[Len]byte)(&k), b64)
}

// ParsePresharedKey decodes a `wg genpsk` style key.
func ParsePresharedKey(b64 []byte) (PresharedKey, error) {
	var k PresharedKey
	return k, decode32((*[Len]byte)(&k), b64)
}

// ParsePublicKey decodes a `wg pubkey` style key.
func ParsePublicKey(s string) (PublicKey, error) {
	var p PublicKey
	return p, decode32((*[Len]byte)(&p), []byte(s))
}

// decode32 decodes base64 into dst using a stack buffer that is cleared
// afterwards; nothing is written to dst unless the input is valid.
//
// Only the canonical spelling is accepted: exactly 44 characters, no CR or
// LF (the decoder skips those even in strict mode), and zero padding bits
// (Strict). Without this one 32-byte key would have four spellings
// differing in the last character, and string comparisons of keys
// (uniqueness, "not the server key") could be bypassed.
func decode32(dst *[Len]byte, b64 []byte) error {
	if len(b64) != encLen || bytes.ContainsAny(b64, "\r\n") {
		return ErrBadKey
	}
	var buf [Len + 1]byte // DecodedLen(44) == 33
	defer clear(buf[:])
	n, err := strictB64.Decode(buf[:], b64)
	if err != nil || n != Len {
		return ErrBadKey
	}
	copy(dst[:], buf[:Len])
	return nil
}

func isZero(b []byte) bool {
	var acc byte
	for _, c := range b {
		acc |= c
	}
	return acc == 0
}

// ---- public key: printable ----

// String returns the base64 form (public data).
func (p PublicKey) String() string { return base64.StdEncoding.EncodeToString(p[:]) }

// MarshalText implements encoding.TextMarshaler (base64).
func (p PublicKey) MarshalText() ([]byte, error) {
	return base64.StdEncoding.AppendEncode(nil, p[:]), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (p *PublicKey) UnmarshalText(b []byte) error { return decode32((*[Len]byte)(p), b) }

// ---- secret keys: never printable, never marshaled ----

func (PrivateKey) String() string               { return redacted }
func (PrivateKey) GoString() string             { return redacted }
func (PrivateKey) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (PrivateKey) Format(f fmt.State, _ rune)   { fmt.Fprint(f, redacted) }
func (PrivateKey) MarshalText() ([]byte, error) { return nil, errNoMarshal }
func (PrivateKey) MarshalJSON() ([]byte, error) { return nil, errNoMarshal }

func (PresharedKey) String() string               { return redacted }
func (PresharedKey) GoString() string             { return redacted }
func (PresharedKey) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (PresharedKey) Format(f fmt.State, _ rune)   { fmt.Fprint(f, redacted) }
func (PresharedKey) MarshalText() ([]byte, error) { return nil, errNoMarshal }
func (PresharedKey) MarshalJSON() ([]byte, error) { return nil, errNoMarshal }

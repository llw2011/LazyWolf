// Package ota verifies a release independently of the distribution server.
// A bundle is magic, a 32-bit big-endian JSON length, a signed manifest
// and exactly one payload. No archive paths, executable scripts or URLs.
package ota

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	Windows          = "windows-amd64"
	Android          = "android-arm64"
	MaxPayload int64 = 256 << 20
	maxHeader        = 8192
	magic            = "LWOTA01\n"
	domain           = "LazyWolf signed client release v1\x00"
)

//go:embed release.pub
var publicKey string

var ErrInvalid = errors.New("ota: invalid release")

type Manifest struct {
	Product  string `json:"product"`
	Version  string `json:"version"`
	Code     int64  `json:"code"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	Rollback bool   `json:"rollback"`
}

type Signed struct {
	Manifest  Manifest `json:"manifest"`
	Signature string   `json:"signature"`
}

func ReleaseKey() ed25519.PublicKey {
	b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(publicKey))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return b
}

// WindowsCode orders three canonical numeric version components.
func WindowsCode(version string) int64 {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return 0
	}
	var code int64
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 999 || strconv.Itoa(n) != part {
			return 0
		}
		code = code*1000 + int64(n)
	}
	return code
}

func (m Manifest) valid(product string) bool {
	n := WindowsCode(m.Version)
	if m.Product != product || n == 0 || m.Size <= 0 || m.Size > MaxPayload ||
		m.Code <= 0 || m.Code > 2100000000 || len(m.SHA256) != 64 || m.SHA256 != strings.ToLower(m.SHA256) {
		return false
	}
	_, err := hex.DecodeString(m.SHA256)
	return err == nil && (product == Windows && n == m.Code || product == Android)
}

func (m Manifest) message() []byte {
	b, _ := json.Marshal(m)
	return append([]byte(domain), b...)
}

func (s Signed) verify(product string, key ed25519.PublicKey) error {
	sig, err := base64.StdEncoding.Strict().DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != s.Signature ||
		len(key) != ed25519.PublicKeySize || !s.Manifest.valid(product) ||
		!ed25519.Verify(key, s.Manifest.message(), sig) {
		return ErrInvalid
	}
	return nil
}

// Verify verifies a manifest with the release key compiled into this binary.
func Verify(s Signed, product string) error { return s.verify(product, ReleaseKey()) }

func Newer(s Signed, currentVersion string) bool {
	current := WindowsCode(currentVersion)
	return current > 0 && !s.Manifest.Rollback && s.Manifest.valid(Windows) && s.Manifest.Code > current
}

func decode(b []byte, product string, key ed25519.PublicKey) (Signed, error) {
	var s Signed
	if len(b) > maxHeader || json.Unmarshal(b, &s) != nil {
		return Signed{}, ErrInvalid
	}
	// Reject unknown fields, duplicate keys and ambiguous encodings.
	canonical, _ := json.Marshal(s)
	if !bytes.Equal(bytes.TrimSpace(b), canonical) || s.verify(product, key) != nil {
		return Signed{}, ErrInvalid
	}
	return s, nil
}

func matches(r io.Reader, m Manifest) bool {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, m.Size+1))
	return err == nil && n == m.Size && hex.EncodeToString(h.Sum(nil)) == m.SHA256
}

// VerifyFile checks the raw payload again on the privileged side of a handoff.
func VerifyFile(f *os.File, s Signed, product string) error {
	if err := Verify(s, product); err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != s.Manifest.Size {
		return ErrInvalid
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil || !matches(f, s.Manifest) {
		return ErrInvalid
	}
	return nil
}

func Inspect(f *os.File, product string) (Signed, int64, error) {
	return InspectWithKey(f, product, ReleaseKey())
}

// ReadHeaderWithKey authenticates only a bundle's bounded header. Callers must
// still check the exact length and digest of the payload before staging it.
func ReadHeaderWithKey(r io.Reader, product string, key ed25519.PublicKey) (Signed, []byte, error) {
	var hdr [12]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil || string(hdr[:8]) != magic {
		return Signed{}, nil, ErrInvalid
	}
	n := binary.BigEndian.Uint32(hdr[8:])
	if n == 0 || n > maxHeader {
		return Signed{}, nil, ErrInvalid
	}
	b := make([]byte, 12+n)
	copy(b, hdr[:])
	if _, err := io.ReadFull(r, b[12:]); err != nil {
		return Signed{}, nil, ErrInvalid
	}
	s, err := decode(b[12:], product, key)
	if err != nil {
		return Signed{}, nil, err
	}
	return s, b, nil
}

func InspectWithKey(f *os.File, product string, key ed25519.PublicKey) (Signed, int64, error) {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > MaxPayload+maxHeader+12 {
		return Signed{}, 0, ErrInvalid
	}
	s, header, err := ReadHeaderWithKey(io.NewSectionReader(f, 0, st.Size()), product, key)
	off := int64(len(header))
	if err != nil || st.Size() != off+s.Manifest.Size || !matches(io.NewSectionReader(f, off, s.Manifest.Size+1), s.Manifest) {
		return Signed{}, 0, ErrInvalid
	}
	return s, off, nil
}

// Pack runs on the publisher's computer. A second digest covers the bytes
// actually written, including a source replacement while packaging.
func Pack(dst io.Writer, src *os.File, m Manifest, key ed25519.PrivateKey) (Signed, error) {
	st, err := src.Stat()
	if len(key) != ed25519.PrivateKeySize || err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > MaxPayload {
		return Signed{}, ErrInvalid
	}
	m.Size = st.Size()
	hash := func(out io.Writer) (string, error) {
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(h, out), io.NewSectionReader(src, 0, m.Size+1))
		if err != nil || n != m.Size {
			return "", ErrInvalid
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	m.SHA256, err = hash(io.Discard)
	if err != nil || !m.valid(m.Product) {
		return Signed{}, ErrInvalid
	}
	s := Signed{m, base64.StdEncoding.EncodeToString(ed25519.Sign(key, m.message()))}
	b, _ := json.Marshal(s)
	hdr := binary.BigEndian.AppendUint32([]byte(magic), uint32(len(b)))
	if _, err = io.Copy(dst, bytes.NewReader(append(hdr, b...))); err != nil {
		return Signed{}, err
	}
	if sum, err := hash(dst); err != nil || sum != m.SHA256 {
		return Signed{}, ErrInvalid
	}
	return s, nil
}

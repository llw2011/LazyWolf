package store

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// altSpellings returns the three non-canonical spellings of a canonical
// key (unused padding bits of the last data character set); the lenient
// decoder maps each to the same 32 bytes.
func altSpellings(t *testing.T, k string) []string {
	t.Helper()
	i := strings.IndexByte(b64Alphabet, k[42])
	if len(k) != 44 || i < 0 || i&3 != 0 {
		t.Fatal("not a canonical key")
	}
	want, _ := base64.StdEncoding.DecodeString(k)
	var out []string
	for d := 1; d < 4; d++ {
		a := k[:42] + string(b64Alphabet[i|d]) + "="
		if got, err := base64.StdEncoding.DecodeString(a); err != nil || string(got) != string(want) {
			t.Fatal("test bug: alternate spelling does not decode to the same key")
		}
		out = append(out, a)
	}
	return out
}

func TestValidKeyCanonicalOnly(t *testing.T) {
	k := randKey(t)
	if !validKey(k) {
		t.Fatal("canonical key rejected")
	}
	for _, a := range altSpellings(t, k) {
		if validKey(a) {
			t.Error("validKey accepted a non-canonical spelling")
		}
	}
}

func TestActivateRejectsAlternateSpellings(t *testing.T) {
	s, _ := open(t)
	a := mustDevice(t, s, "a", true)
	b := mustDevice(t, s, "b", false)
	for _, alt := range altSpellings(t, a.PublicKey) {
		if err := s.ActivateDevice(b.ID, alt); !errors.Is(err, ErrInvalid) {
			t.Errorf("alternate spelling of another device's key accepted: %v", err)
		}
	}
	for _, alt := range altSpellings(t, s.ServerPublicKey().String()) {
		if err := s.ActivateDevice(b.ID, alt); !errors.Is(err, ErrInvalid) {
			t.Errorf("alternate spelling of the server key accepted: %v", err)
		}
	}
	if err := s.ActivateDevice(b.ID, s.ServerPublicKey().String()); !errors.Is(err, ErrInvalid) {
		t.Errorf("server key accepted as device key: %v", err)
	}
	if d, _ := s.Device(b.ID); d.Status != StatusPending || d.PublicKey != "" {
		t.Fatal("rejected activation changed the device")
	}
	k := randKey(t)
	if err := s.ActivateDevice(b.ID, k); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Device(b.ID); d.PublicKey != k || d.Status != StatusActive {
		t.Fatal("activated device does not hold the canonical key")
	}
}

func TestValidateRejectsNonCanonicalState(t *testing.T) {
	s, _ := open(t)
	a := mustDevice(t, s, "a", true)
	mustDevice(t, s, "b", true)
	ia, ib := s.st.deviceIndex(a.ID), 1-s.st.deviceIndex(a.ID)

	// A non-canonical spelling of an active device key.
	st := s.st.clone()
	st.Devices[ia].PublicKey = altSpellings(t, a.PublicKey)[0]
	if err := st.validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("non-canonical device key accepted: %v", err)
	}
	// Second device uses an alternate spelling of the first one's key.
	st = s.st.clone()
	st.Devices[ib].PublicKey = altSpellings(t, a.PublicKey)[1]
	if err := st.validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("alternate spelling of a duplicate key accepted: %v", err)
	}
	// Device uses an alternate spelling of the server key.
	st = s.st.clone()
	st.Devices[ib].PublicKey = altSpellings(t, st.ServerPublicKey)[2]
	if err := st.validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("alternate spelling of the server key accepted: %v", err)
	}
	// Non-canonical server key.
	st = s.st.clone()
	st.ServerPublicKey = altSpellings(t, st.ServerPublicKey)[0]
	if err := st.validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("non-canonical server key accepted: %v", err)
	}
	// Duplicate detection on the canonical form, also for revoked devices.
	st = s.st.clone()
	st.Devices[ib].PublicKey = a.PublicKey
	if err := st.validate(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "reuses") {
		t.Errorf("duplicate canonical key accepted: %v", err)
	}
	if err := s.RevokeDevice(a.ID); err != nil {
		t.Fatal(err)
	}
	c := mustDevice(t, s, "c", false)
	if err := s.ActivateDevice(c.ID, a.PublicKey); !errors.Is(err, ErrInvalid) {
		t.Errorf("revoked device's key reused: %v", err)
	}
	if err := s.st.validate(); err != nil {
		t.Fatalf("store state invalid: %v", err)
	}
}

func TestActivateRejectsZeroKey(t *testing.T) {
	s, _ := open(t)
	d := mustDevice(t, s, "pc", false)
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	err := s.ActivateDevice(d.ID, zero)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "all zeros") {
		t.Fatalf("all-zero public key accepted or unclear error: %v", err)
	}
	if got, _ := s.Device(d.ID); got.Status != StatusPending {
		t.Fatal("device activated with zero key")
	}
}

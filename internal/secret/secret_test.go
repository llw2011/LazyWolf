package secret

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	if !Supported() {
		if _, err := Protect([]byte("x"), "t"); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Protect on unsupported platform: %v", err)
		}
		if _, err := Unprotect([]byte("x"), "t"); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Unprotect on unsupported platform: %v", err)
		}
		t.Skip("no encryption at rest on this platform (" + Scheme() + ")")
	}
	plain := make([]byte, 300)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	blob, err := Protect(plain, "test")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, plain[:32]) {
		t.Fatal("blob contains plaintext")
	}
	got, err := Unprotect(blob, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("round trip mismatch")
	}
	if _, err := Unprotect(blob, "other"); err == nil {
		t.Fatal("blob opened with a different label (entropy not applied)")
	}
	bad := bytes.Clone(blob)
	bad[len(bad)/2] ^= 0xff
	if _, err := Unprotect(bad, "test"); err == nil {
		t.Fatal("tampered blob decrypted")
	}
	if _, err := Unprotect([]byte("garbage"), "test"); err == nil {
		t.Fatal("garbage decrypted")
	}
	// Empty plaintext round-trips too.
	eb, err := Protect(nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if e, err := Unprotect(eb, "test"); err != nil || len(e) != 0 {
		t.Fatalf("empty round trip: %v len=%d", err, len(e))
	}
}

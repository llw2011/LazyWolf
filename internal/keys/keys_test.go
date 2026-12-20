package keys

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != Len {
		t.Fatalf("bad test vector")
	}
	return b
}

// RFC 7748 §6.1: Alice/Bob keys. These private keys are NOT clamped, which
// is exactly what `wg pubkey` must handle: it clamps before X25519.
func TestRFC7748PublicKeys(t *testing.T) {
	for _, v := range []struct{ priv, pub string }{
		{"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"},
		{"5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"},
	} {
		var k PrivateKey
		copy(k[:], unhex(t, v.priv))
		// Through the wg text encoding, as `wg pubkey` would see it.
		enc := k.AppendBase64(nil)
		k2, err := ParsePrivateKey(enc)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := k2.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(pub[:]) != v.pub {
			t.Errorf("public key mismatch for RFC 7748 vector %s...", v.pub[:8])
		}
		// Clamping the stored private key (as `wg genkey` does) must not
		// change the public key.
		c := k2
		Clamp((*[Len]byte)(&c))
		if c == k2 {
			t.Error("RFC vector unexpectedly already clamped")
		}
		cpub, _ := c.PublicKey()
		if cpub != pub {
			t.Error("clamped and unclamped encodings give different public keys")
		}
	}
}

// RFC 7748 §6.1 shared secret and §5.2 X25519 function vectors, checked
// against crypto/ecdh to pin the primitive we build on.
func TestRFC7748X25519(t *testing.T) {
	x := ecdh.X25519()
	dh := func(scalar, u []byte) []byte {
		t.Helper()
		k, err := x.NewPrivateKey(scalar)
		if err != nil {
			t.Fatal(err)
		}
		p, err := x.NewPublicKey(u)
		if err != nil {
			t.Fatal(err)
		}
		out, err := k.ECDH(p)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	a := unhex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bPub := unhex(t, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	if got := hex.EncodeToString(dh(a, bPub)); got != "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742" {
		t.Error("shared secret mismatch")
	}
	for _, v := range []struct{ k, u, out string }{
		{"a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"},
		{"4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"},
	} {
		if got := hex.EncodeToString(dh(unhex(t, v.k), unhex(t, v.u))); got != v.out {
			t.Errorf("X25519 vector %s... mismatch", v.out[:8])
		}
	}
	// Iterated vector: k = u = 9; after 1 and 1000 iterations.
	k := make([]byte, Len)
	k[0] = 9
	u := bytes.Clone(k)
	for i := 1; i <= 1000; i++ {
		k, u = dh(k, u), k
		switch i {
		case 1:
			if hex.EncodeToString(k) != "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079" {
				t.Error("1 iteration mismatch")
			}
		case 1000:
			if hex.EncodeToString(k) != "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51" {
				t.Error("1000 iterations mismatch")
			}
		}
	}
}

func TestGeneratedKeys(t *testing.T) {
	seen := map[PrivateKey]bool{}
	for range 32 {
		k, err := NewPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		if k[0]&7 != 0 || k[31]&0x80 != 0 || k[31]&0x40 == 0 {
			t.Fatal("generated private key is not clamped like wg genkey")
		}
		if seen[k] {
			t.Fatal("duplicate private key")
		}
		seen[k] = true
		pub, err := k.PublicKey()
		if err != nil || pub.IsZero() {
			t.Fatal("bad public key")
		}
		// Round trip through text forms.
		k2, err := ParsePrivateKey(k.AppendBase64(nil))
		if err != nil || k2 != k {
			t.Fatal("private key base64 round trip failed")
		}
		p2, err := ParsePublicKey(pub.String())
		if err != nil || p2 != pub {
			t.Fatal("public key base64 round trip failed")
		}
		if len(pub.String()) != 44 || !strings.HasSuffix(pub.String(), "=") {
			t.Fatal("public key is not 44-char wg base64")
		}
		psk, err := NewPresharedKey()
		if err != nil || psk.IsZero() {
			t.Fatal("bad PSK")
		}
		if q, err := ParsePresharedKey(psk.AppendBase64(nil)); err != nil || q != psk {
			t.Fatal("PSK round trip failed")
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, s := range []string{
		"", "abc", "not base64 at all!!",
		strings.Repeat("A", 43),        // missing padding
		strings.Repeat("A", 44),        // 33 bytes
		strings.Repeat("A", 48),        // 36 bytes
		strings.Repeat("A", 42) + "==", // 31 bytes
	} {
		if _, err := ParsePublicKey(s); err == nil {
			t.Errorf("accepted %d-char input", len(s))
		}
		if _, err := ParsePrivateKey([]byte(s)); err == nil {
			t.Errorf("private: accepted %d-char input", len(s))
		}
	}
	if _, err := ParsePrivateKey([]byte(strings.Repeat("A", 43) + "=")); err != nil {
		t.Errorf("valid 32-byte encoding rejected: %v", err)
	}
}

func TestRedaction(t *testing.T) {
	k, _ := NewPrivateKey()
	psk, _ := NewPresharedKey()
	kb, pb := string(k.AppendBase64(nil)), string(psk.AppendBase64(nil))
	type wrap struct {
		K PrivateKey
		P PresharedKey
	}
	w := wrap{k, psk}
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("x", "k", k, "psk", psk, "pk", &k)
	outs := []string{
		fmt.Sprint(k), fmt.Sprint(&k), fmt.Sprintf("%v %+v %#v %s %q %x %X %d", k, k, k, k, k, k, k, k),
		fmt.Sprintf("%v %+v %#v %s %q %x %d", psk, psk, psk, psk, psk, psk, psk),
		fmt.Sprintf("%v %+v %#v", w, w, w), logBuf.String(),
	}
	for _, o := range outs {
		if strings.Contains(o, kb) || strings.Contains(o, pb) || strings.Contains(o, fmt.Sprint(k[:])) || strings.Contains(o, fmt.Sprintf("%x", k[:])) || strings.Contains(o, fmt.Sprintf("%x", psk[:])) {
			t.Fatal("secret leaked through formatting (value not printed)")
		}
		if !strings.Contains(o, "[redacted]") {
			t.Fatal("expected [redacted] marker")
		}
	}
	if _, err := json.Marshal(w); err == nil {
		t.Error("JSON marshaling of secret keys was not refused")
	}
	if _, err := json.Marshal(&k); err == nil {
		t.Error("JSON marshaling of *PrivateKey was not refused")
	}
	k.Zero()
	psk.Zero()
	if !k.IsZero() || !psk.IsZero() {
		t.Error("Zero did not wipe")
	}
}

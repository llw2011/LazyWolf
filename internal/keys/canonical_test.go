package keys

import (
	"encoding/base64"
	"strings"
	"testing"
)

const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// altSpellings returns the three non-canonical spellings of a 44-char
// key: the last data character with its two unused padding bits set.
// The lenient decoder maps all of them to the same 32 bytes.
func altSpellings(t *testing.T, s string) []string {
	t.Helper()
	i := strings.IndexByte(b64Alphabet, s[42])
	if len(s) != 44 || s[43] != '=' || i < 0 || i&3 != 0 {
		t.Fatal("not a canonical 44-char key")
	}
	var out []string
	for d := 1; d < 4; d++ {
		out = append(out, s[:42]+string(b64Alphabet[i|d])+"=")
	}
	return out
}

func TestNonCanonicalRejected(t *testing.T) {
	for range 20 {
		k, err := NewPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := k.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		psk, err := NewPresharedKey()
		if err != nil {
			t.Fatal(err)
		}
		for _, canon := range []string{pub.String(), string(k.AppendBase64(nil)), string(psk.AppendBase64(nil))} {
			want, _ := base64.StdEncoding.DecodeString(canon)
			bad := altSpellings(t, canon)
			// Line breaks are skipped by the decoder even in strict mode.
			bad = append(bad, canon[:20]+"\n"+canon[20:], canon[:20]+"\r\n"+canon[20:], canon[:43]+"\n", canon+"\n", " "+canon)
			for j, s := range bad {
				if j < 3 {
					// Sanity: the lenient decoder accepts it as the same key.
					if got, err := base64.StdEncoding.DecodeString(s); err != nil || string(got) != string(want) {
						t.Fatal("test bug: alternate spelling does not decode to the same key")
					}
				}
				if _, err := ParsePublicKey(s); err == nil {
					t.Errorf("ParsePublicKey accepted non-canonical spelling #%d", j)
				}
				if _, err := ParsePrivateKey([]byte(s)); err == nil {
					t.Errorf("ParsePrivateKey accepted non-canonical spelling #%d", j)
				}
				if _, err := ParsePresharedKey([]byte(s)); err == nil {
					t.Errorf("ParsePresharedKey accepted non-canonical spelling #%d", j)
				}
				var p PublicKey
				if err := p.UnmarshalText([]byte(s)); err == nil || !p.IsZero() {
					t.Errorf("UnmarshalText accepted non-canonical spelling #%d", j)
				}
			}
			if p, err := ParsePublicKey(canon); err != nil || p.String() != canon {
				t.Error("canonical spelling rejected or not round-tripped")
			}
		}
	}
}

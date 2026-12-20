package ota

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/iotest"
)

func TestBundleCheckReadsOnlyWindowsHeader(t *testing.T) {
	ctx := t.Context()
	s, key, payload, bundle := fixture(t, Windows)
	size := int64(len(bundle))
	reader := bytes.NewReader(bundle)
	if got, err := checkBundle(ctx, reader, size, key); err != nil || got != s || reader.Len() != len(payload) {
		t.Fatalf("unexpected header or payload position: %v, remaining %d", err, reader.Len())
	}
	header := bundle[:len(bundle)-len(payload)]
	if got, err := checkBundle(ctx, iotest.OneByteReader(bytes.NewReader(header)), size, key); err != nil || got != s {
		t.Fatalf("fragmented header rejected: %v", err)
	}
	for _, n := range []int64{-1, 0, int64(len(header)), size - 1, size + 1, MaxPayload + maxHeader + 13} {
		if got, err := checkBundle(ctx, bytes.NewReader(header), n, key); !errors.Is(err, ErrInvalid) || got != (Signed{}) {
			t.Errorf("accepted bundle length %d", n)
		}
	}
	_, androidKey, _, android := fixture(t, Android)
	if _, err := checkBundle(ctx, bytes.NewReader(android), int64(len(android)), androidKey); !errors.Is(err, ErrInvalid) {
		t.Fatal("Android release accepted")
	}
	if _, err := CheckBundle(ctx, bytes.NewReader(header), size); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted a test signer as the official signer")
	}
	if name, err := DownloadBundle(ctx, bytes.NewReader(bundle), size, s, t.TempDir(), nil); !errors.Is(err, ErrInvalid) || name != "" {
		t.Fatal("download trusted the caller's signature")
	}
}

func TestDownloadBundleProgressAndIntegrity(t *testing.T) {
	s, key, payload, bundle := fixture(t, Windows)
	size := int64(len(bundle))
	dir := t.TempDir()
	var events []int64
	report := func(n, total int64) {
		if total != int64(len(payload)) || n > total || len(events) > 0 && n <= events[len(events)-1] {
			t.Fatal("invalid byte progress")
		}
		events = append(events, n)
	}
	name, err := downloadBundle(t.Context(), iotest.DataErrReader(bytes.NewReader(bundle)), size, s, dir, report, key)
	if err != nil || filepath.Dir(name) != dir || filepath.Ext(name) != ".part" {
		t.Fatalf("staging failed: %v", err)
	}
	if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("incorrect Windows payload")
	}
	if len(events) < 3 || events[0] != 0 || events[len(events)-1] != s.Manifest.Size {
		t.Fatalf("incomplete progress: %v", events)
	}
	if _, err := downloadBundle(t.Context(), bytes.NewReader(bundle), size, s, name, nil, key); !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted file as staging directory")
	}

	for _, mode := range []string{"signature", "expected", "digest", "short", "extra", "read error", "canceled", "cancel progress"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dir := t.TempDir()
			events = nil
			want := s
			data := bytes.Clone(bundle)
			var r io.Reader = bytes.NewReader(data)
			switch mode {
			case "signature":
				data[len(data)-len(payload)-5] ^= 1
			case "expected":
				want.Signature += "x"
			case "digest":
				data[len(data)-1] ^= 1
			case "short":
				r = bytes.NewReader(data[:len(data)-1])
			case "extra":
				r = bytes.NewReader(append(data, 0))
			case "read error":
				r = io.MultiReader(r, iotest.ErrReader(io.ErrUnexpectedEOF))
			case "canceled":
				cancel()
			}
			got, err := downloadBundle(ctx, r, size, want, dir, func(n, total int64) {
				report(n, total)
				if mode == "cancel progress" && n > 0 {
					cancel()
				}
			}, key)
			if files, e := os.ReadDir(dir); e != nil || len(files) != 0 || got != "" || err == nil || slices.Contains(events, s.Manifest.Size) {
				t.Fatal("failed update exposed a file or reported completion")
			}
			if mode == "canceled" || mode == "cancel progress" {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("lost cancellation: %v", err)
				}
			}
		})
	}
}

func TestBundleRejectsSignedRollbackAndReplacement(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(t.TempDir(), "payload")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.Write([]byte("same payload")); err != nil {
		t.Fatal(err)
	}
	pack := func(version string, rollback bool) (Signed, []byte) {
		var b bytes.Buffer
		s, err := Pack(&b, f, Manifest{Product: Windows, Version: version, Code: WindowsCode(version), Rollback: rollback}, key)
		if err != nil {
			t.Fatal(err)
		}
		return s, b.Bytes()
	}
	ctx := t.Context()
	current, _ := pack("1.2.4", false)
	for _, rollback := range []bool{false, true} {
		s, data := pack("1.2.3", rollback)
		size := int64(len(data))
		if _, err := checkBundle(ctx, bytes.NewReader(data), size, pub); (err != nil) != rollback {
			t.Fatalf("rollback=%v, err=%v", rollback, err)
		}
		expected := current
		if rollback {
			expected = s
		}
		if _, err := downloadBundle(ctx, bytes.NewReader(data), size, expected, t.TempDir(), func(_, _ int64) {
			t.Fatal("unexpected release reached staging")
		}, pub); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted signed rollback or replacement: %v", err)
		}
	}
}

//go:build windows

package localupdate

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"lazywolf/internal/ota"
)

func TestBridgeArguments(t *testing.T) {
	name := bridgeName()
	if bridgePID(name) != uint32(os.Getpid()) || name == bridgeName() {
		t.Fatal("pipe identity not bound to the UI process")
	}
	suffix := "-" + strings.Repeat("a", 32)
	for _, bad := range []string{"", name + "/file", "0" + suffix, "01" + suffix, "-1" + suffix,
		"4294967296" + suffix, "1-" + strings.Repeat("g", 32), "1-../", "1-" + strings.Repeat("a", 31)} {
		if bridgePID(bad) != 0 {
			t.Fatalf("accepted %q", bad)
		}
		if code, handled := HandleHelper([]string{bridgeSwitch, bad}); code != bridgeUnavailable || !handled {
			t.Fatal("invalid helper arguments fell through")
		}
	}
	if _, ok := HandleHelper([]string{"-other"}); ok {
		t.Fatal("intercepted another entry point")
	}
	if code, ok := HandleHelper([]string{bridgeSwitch, name, "other-file"}); code != bridgeUnavailable || !ok {
		t.Fatal("accepted caller-supplied path")
	}
}

func TestBridgeCanceledWithoutElevation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, path, err := Elevated(ctx, 0, ota.Signed{}, "", nil); path != "" || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation did not stop launch")
	}
	if _, path, err := Elevated(t.Context(), 0, ota.Signed{Signature: "foreign"}, "", nil); path != "" || !errors.Is(err, ota.ErrInvalid) {
		t.Fatal("invalid selection did not stop launch")
	}
	h, err := listenBridge(bridgeName())
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if peer, err := acceptBridge(ctx, h); peer != 0 || err == nil {
		t.Fatal("canceled pipe accepted an unverified peer")
	}
}

func TestBridgeStatus(t *testing.T) {
	for _, tt := range []struct {
		code, peer             uint32
		launch, transfer, want error
	}{
		{36, 36, nil, nil, nil},
		{0, 0, nil, nil, ota.ErrUnavailable},
		{36, 40, nil, nil, ota.ErrUnavailable},
		{36, 36, context.Canceled, nil, context.Canceled},
		{36, 36, nil, io.ErrUnexpectedEOF, ota.ErrUnavailable},
		{36, 36, nil, ota.ErrInvalid, ota.ErrInvalid},
		{bridgeUnavailable, 36, nil, nil, ota.ErrUnavailable},
		{bridgeInvalid, 36, nil, io.EOF, ota.ErrInvalid},
		{bridgeEmpty, 36, nil, nil, ota.ErrNoUpdate},
	} {
		if got := bridgeResult(t.Context(), tt.code, tt.peer, tt.launch, tt.transfer); !errors.Is(got, tt.want) {
			t.Errorf("exit %d, peer %d: %v, want %v", tt.code, tt.peer, got, tt.want)
		}
	}
}

type bridgeStream struct {
	io.Reader
	io.Writer
}

func TestBridgeRefusesUnknownOperationAndUnsignedInput(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("C:/file")
	if !errors.Is(sendBridge(t.Context(), &buf), ota.ErrUnavailable) || buf.String() != ":/file" {
		t.Fatal("unexpected helper operation")
	}
	buf.Reset()
	if writePackage(&buf, strings.NewReader("not a release"), ota.Signed{}, readBundle) == nil || buf.Len() != 0 {
		t.Fatal("unverified data sent to UI")
	}
	for _, n := range []int64{-1, 0, 256, 1 << 50} {
		buf.Reset()
		if err := binary.Write(&buf, binary.BigEndian, n); err != nil {
			t.Fatal(err)
		}
		buf.WriteString("not a release")
		s, path, err := readBridge(t.Context(), bridgeStream{&buf, io.Discard}, ota.Signed{}, "", nil)
		if err == nil || path != "" || s != (ota.Signed{}) {
			t.Fatal("untrusted reply accepted")
		}
	}
}

// Opt in alongside the existing release tests. No UAC, host data or services.
func TestPublishedReleaseFixturesLocalBridge(t *testing.T) {
	run := flag.Lookup("test.run")
	if os.Getenv("LAZYWOLF_OTA_FIXTURES") != "1" || run == nil || run.Value.String() == "" {
		t.Skip("requires a focused, explicitly enabled release test")
	}
	matches, err := filepath.Glob(filepath.Join("..", "..", "artifacts", "releases", "desktop", "*", "windows-amd64.lwupdate"))
	if err != nil || len(matches) != 1 {
		t.Fatal("expected one desktop release")
	}
	f, err := os.Open(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s, offset, err := ota.Inspect(f, ota.Windows)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []byte{readHeader, readBundle} {
		var request, reply bytes.Buffer
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		if err := writePackage(&reply, f, s, mode); err != nil {
			t.Fatal(err)
		}
		var want ota.Signed
		expected := 8 + offset
		if mode == readBundle {
			want = s
			expected += s.Manifest.Size
		}
		if int64(reply.Len()) != expected {
			t.Fatal("incorrect disclosure length")
		}
		var done int64
		got, path, err := readBridge(t.Context(), bridgeStream{&reply, &request}, want, t.TempDir(), func(n, _ int64) { done = n })
		if err != nil || got != s || !bytes.Equal(request.Bytes(), []byte{mode}) {
			t.Fatal("invalid exchange", err)
		}
		if mode == readHeader && (path != "" || done != 0) || mode == readBundle && (path == "" || done != s.Manifest.Size) {
			t.Fatal("wrong update result")
		}
	}
}

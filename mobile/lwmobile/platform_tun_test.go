package lwmobile

import (
	"errors"
	"io"
	"testing"

	"golang.zx2c4.com/wireguard/tun"
)

type byteWriteResult struct {
	n   int
	err error
}

type byteWriteTUN struct {
	tun.Device
	results []byteWriteResult
	calls   int
}

func (t *byteWriteTUN) Write(bufs [][]byte, offset int) (int, error) {
	if len(bufs) != 1 {
		panic("native adapter did not split packet writes")
	}
	result := t.results[t.calls]
	t.calls++
	return result.n, result.err
}

func TestNativeByteWritesBecomeCompletedPacketCounts(t *testing.T) {
	wantErr := errors.New("native packet failed")
	for _, tc := range []struct {
		name    string
		results []byteWriteResult
		n       int
		err     error
		rx      int64
	}{
		{"success", []byteWriteResult{{n: 84}, {n: 40}}, 2, nil, 124},
		{"first error", []byteWriteResult{{err: wantErr}}, 0, wantErr, 0},
		{"later error", []byteWriteResult{{n: 84}, {err: wantErr}}, 1, wantErr, 84},
		{"short write", []byteWriteResult{{n: 12}}, 0, io.ErrShortWrite, 0},
		{"later short write", []byteWriteResult{{n: 84}, {n: 12}}, 1, io.ErrShortWrite, 84},
		// NativeTun only accumulates bytes for writes with nil error; do not
		// infer a delivered packet from an inconsistent bytes+error result.
		{"bytes with error", []byteWriteResult{{n: 84, err: wantErr}}, 0, wantErr, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := &byteWriteTUN{results: tc.results}
			traffic := newSessionTraffic(func() {})
			defer traffic.close()
			dev := &countedTUN{Device: &packetWriteTUN{Device: base}, traffic: traffic}
			n, err := dev.Write([][]byte{make([]byte, 100), make([]byte, 56)}, 16)
			if n != tc.n || !errors.Is(err, tc.err) {
				t.Fatalf("write result %d, %v; want %d, %v", n, err, tc.n, tc.err)
			}
			if base.calls != len(tc.results) {
				t.Fatalf("native calls %d, want %d", base.calls, len(tc.results))
			}
			if rx, tx := traffic.snapshot(); rx != tc.rx || tx != 0 {
				t.Fatalf("rx/tx %d/%d, want %d/0", rx, tx, tc.rx)
			}
		})
	}
}

func TestNativeByteWriteRejectsInvalidOffsetBeforeNativeCall(t *testing.T) {
	base := &byteWriteTUN{}
	dev := &packetWriteTUN{Device: base}
	for _, offset := range []int{-1, 5} {
		if n, err := dev.Write([][]byte{make([]byte, 4)}, offset); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
			t.Fatalf("offset %d: %d, %v", offset, n, err)
		}
	}
	if base.calls != 0 {
		t.Fatal("invalid write reached native device")
	}
}

package homebrowser

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
)

type testSurface struct {
	first, next []byte
	inputs      []Input
	closed      int
	ctx         context.Context
	liveAtClose bool
}

func (s *testSurface) open(ctx context.Context, _ Policy, _ Viewport) (Surface, error) {
	s.ctx = ctx
	return s, nil
}

func (s *testSurface) Close() error {
	s.closed++
	s.liveAtClose = s.ctx != nil && s.ctx.Err() == nil
	return nil
}

func (s *testSurface) Apply(_ context.Context, in Input) error {
	s.inputs = append(s.inputs, in)
	return nil
}

func (s *testSurface) Snapshot(context.Context) ([]byte, error) {
	if len(s.inputs) == 0 {
		return s.first, nil
	}
	return s.next, nil
}

func testPNG(t *testing.T, width int, pixel uint8) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, width, 320))
	img.SetGray(0, 0, color.Gray{Y: pixel})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func startWindow(t *testing.T, open OpenSurface) (net.Conn, chan struct{}, <-chan error) {
	t.Helper()
	policy, err := NewPolicy("https://site.example/")
	if err != nil {
		t.Fatal(err)
	}
	return startWindowWithPolicy(t, policy, open)
}

func startWindowWithPolicy(t *testing.T, policy Policy, open OpenSurface) (net.Conn, chan struct{}, <-chan error) {
	t.Helper()
	viewer, host := net.Pipe()
	t.Cleanup(func() { viewer.Close() })
	if err := viewer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	revoke := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ServeWindow(t.Context(), revoke, time.Minute, host, policy, Viewport{Width: 240, Height: 320}, open)
	}()
	return viewer, revoke, done
}

func (s *testSurface) expectClosed(t *testing.T, done <-chan error, want error, actions int) {
	t.Helper()
	select {
	case err := <-done:
		if s.liveAtClose {
			t.Fatal("driver closed before its rendering context was canceled")
		}
		if !errors.Is(err, want) || s.closed != 1 || len(s.inputs) != actions {
			t.Fatalf("exit=%v want=%v closes=%d inputs=%d", err, want, s.closed, len(s.inputs))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("window did not release its resources")
	}
}

func TestServeWindowCancelsPartiallyOpenedDriver(t *testing.T) {
	s := &testSurface{}
	failed := errors.New("launch failed")
	_, _, done := startWindow(t, func(ctx context.Context, _ Policy, _ Viewport) (Surface, error) {
		s.ctx = ctx
		return s, failed
	})
	s.expectClosed(t, done, failed, 0)
}

// Close the grant synchronously at a packet boundary, before the server
// can send the remaining bytes or take an already buffered gesture.
type revokeAfterWrite struct {
	net.Conn
	left   int
	revoke chan struct{}
}

func (c *revokeAfterWrite) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.left--
	if c.left == 0 {
		close(c.revoke)
	}
	return n, err
}

func TestServeWindowRejectsRemainingFrameAndQueuedGestureOnRevocation(t *testing.T) {
	p, err := NewPolicy("https://site.example/")
	if err != nil {
		t.Fatal(err)
	}
	for _, after := range []int{1, 2} {
		s := &testSurface{first: testPNG(t, 240, 0)}
		viewer, host := net.Pipe()
		t.Cleanup(func() { viewer.Close() })
		if err := viewer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		c := &revokeAfterWrite{host, after, make(chan struct{})}
		done := make(chan error, 1)
		go func() {
			done <- ServeWindow(t.Context(), c.revoke, time.Minute, c, p, Viewport{Width: 240, Height: 320}, s.open)
		}()
		// The first frame is still blocked in Write while input is queued.
		if err := writePacket(viewer, []byte(`{"kind":"tap","x":1,"y":1}`)); err != nil {
			t.Fatal(err)
		}
		frame, err := readPacket(viewer, maxImageBytes)
		if after == 1 && !errors.Is(err, io.EOF) {
			t.Fatal("sent frame data after the grant closed at the header", err)
		}
		if after == 2 && (err != nil || !bytes.Equal(frame, s.first)) {
			t.Fatal("expected one completed frame before revocation", err)
		}
		s.expectClosed(t, done, ErrRevoked, 0)
	}
}

func TestServeWindowFirstFrameAndGesture(t *testing.T) {
	s := &testSurface{first: testPNG(t, 240, 0), next: testPNG(t, 240, 255)}
	viewer, revoke, done := startWindow(t, s.open)
	if first, err := readPacket(viewer, maxImageBytes); err != nil || !bytes.Equal(first, s.first) {
		t.Fatal("missing initial frame", err)
	}
	if err := writePacket(viewer, []byte(`{"kind":"tap","x":239,"y":319}`)); err != nil {
		t.Fatal(err)
	}
	if next, err := readPacket(viewer, maxImageBytes); err != nil || !bytes.Equal(next, s.next) {
		t.Fatal("missing changed frame", err)
	}
	close(revoke)
	s.expectClosed(t, done, ErrRevoked, 1)
	if s.inputs[0] != (Input{Kind: "tap", X: 239, Y: 319}) {
		t.Fatal("wrong gesture delivered")
	}
	if _, err := readPacket(viewer, maxImageBytes); !errors.Is(err, io.EOF) {
		t.Fatal("stream still accessible after revocation", err)
	}
}

func TestServeWindowRejectsInvalidAction(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		s := &testSurface{first: testPNG(t, 240, 0)}
		viewer, _, done := startWindow(t, s.open)
		if _, err := readPacket(viewer, maxImageBytes); err != nil {
			t.Fatal(err)
		}
		var err error
		want := ErrInvalidInput
		if oversized {
			// Reject the length before reading or allocating the payload.
			err = binary.Write(viewer, binary.BigEndian, uint32(maxInputBytes+1))
			want = ErrFrame
		} else {
			err = writePacket(viewer, []byte(`{"kind":"tap","x":240,"y":0}`))
		}
		if err != nil {
			t.Fatal(err)
		}
		s.expectClosed(t, done, want, 0)
	}
}

func TestServeWindowCancelsDuringLaunch(t *testing.T) {
	for _, disconnect := range []bool{false, true} {
		s := &testSurface{}
		started := make(chan struct{})
		viewer, revoke, done := startWindow(t, func(ctx context.Context, _ Policy, _ Viewport) (Surface, error) {
			close(started)
			<-ctx.Done()
			return s, context.Cause(ctx)
		})
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("browser did not start")
		}
		want := ErrRevoked
		if disconnect {
			viewer.Close()
			want = io.EOF
		} else {
			close(revoke)
		}
		s.expectClosed(t, done, want, 0)
	}
}

func TestServeWindowRejectsWrongOrBrokenImage(t *testing.T) {
	pngData := testPNG(t, 240, 0)
	for _, bad := range [][]byte{testPNG(t, 241, 0), pngData[:len(pngData)-1], append(pngData, 0)} {
		s := &testSurface{first: bad}
		viewer, _, done := startWindow(t, s.open)
		if _, err := readPacket(viewer, maxImageBytes); !errors.Is(err, io.EOF) {
			t.Fatal("invalid frame was exposed", err)
		}
		s.expectClosed(t, done, ErrFrame, 0)
	}
}

type changingTestSurface struct {
	*testSurface
	changes chan struct{}
	frames  chan []byte
}

func (s *changingTestSurface) open(ctx context.Context, _ Policy, _ Viewport) (Surface, error) {
	s.ctx = ctx
	return s, nil
}

func (s *changingTestSurface) Changes() <-chan struct{} { return s.changes }

func (s *changingTestSurface) Snapshot(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case frame := <-s.frames:
		return frame, nil
	}
}

func TestDashboardScrollOnlyAndLiveUpdates(t *testing.T) {
	p, err := NewDashboardPolicy("http://127.0.0.1/")
	if err != nil || !p.Dynamic() || !p.Dashboard() {
		t.Fatal("missing read-only live policy", err)
	}
	first, changed := testPNG(t, 240, 0), testPNG(t, 240, 255)
	for _, input := range []string{`{"kind":"tap","x":0,"y":1}`, `{"kind":"backspace"}`, `{"kind":"text","text":"a"}`} {
		s := &changingTestSurface{&testSurface{}, make(chan struct{}, 1), make(chan []byte, 1)}
		viewer, _, done := startWindowWithPolicy(t, p, s.open)
		s.frames <- first
		if got, err := readPacket(viewer, maxImageBytes); err != nil || !bytes.Equal(got, first) {
			t.Fatal("dashboard first image", err)
		}
		s.frames <- changed
		s.changes <- struct{}{}
		if got, err := readPacket(viewer, maxImageBytes); err != nil || !bytes.Equal(got, append([]byte{devicecatalog.WindowUpdate}, changed...)) {
			t.Fatal("dashboard live image", err)
		}
		if err := writePacket(viewer, []byte(input)); err != nil {
			t.Fatal(err)
		}
		s.expectClosed(t, done, ErrInvalidInput, 0)
	}
}

func TestServeWindowDynamicRepaintsAndAcknowledgements(t *testing.T) {
	p, err := NewDynamicPolicy("http://127.0.0.1/")
	if err != nil {
		t.Fatal(err)
	}
	first, changed := testPNG(t, 240, 0), testPNG(t, 240, 255)
	s := &changingTestSurface{&testSurface{}, make(chan struct{}, 2), make(chan []byte, 2)}
	viewer, revoke, done := startWindowWithPolicy(t, p, s.open)
	expect := func(want []byte) {
		t.Helper()
		got, err := readPacket(viewer, maxImageBytes)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("wrong frame: got %d bytes, want %d, err=%v", len(got), len(want), err)
		}
	}
	s.frames <- first
	expect(first)
	// A DOM mutation with identical pixels must not produce a packet.
	s.frames <- first
	s.changes <- struct{}{}
	s.frames <- changed
	s.changes <- struct{}{}
	expect(append([]byte{devicecatalog.WindowUpdate}, changed...))
	// Another identical invalidation and then a gesture with no visual effect.
	// The gesture response must be delivered as an unmarked PNG.
	s.frames <- changed
	s.changes <- struct{}{}
	s.frames <- changed
	if err := writePacket(viewer, []byte(`{"kind":"tap","x":1,"y":1}`)); err != nil {
		t.Fatal(err)
	}
	expect(changed)
	close(revoke)
	s.expectClosed(t, done, ErrRevoked, 1)
}

func TestServeWindowPrioritizesQueuedGesture(t *testing.T) {
	in := Input{Kind: "tap", X: 1, Y: 2}
	for range 32 {
		input := make(chan Input, 1)
		changes := make(chan struct{}, 1)
		input <- in
		changes <- struct{}{}
		got, update, err := nextWindowEvent(t.Context(), input, changes)
		if err != nil || update || got != in {
			t.Fatal("queued input was displaced by an invalidation", err)
		}
	}
}

func TestServeWindowRequiresLiveChangeSource(t *testing.T) {
	p, err := NewDynamicPolicy("http://127.0.0.1/")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"missing", "nil", "closed"} {
		t.Run(mode, func(t *testing.T) {
			s := &changingTestSurface{testSurface: &testSurface{}}
			open := s.open
			switch mode {
			case "missing":
				open = s.testSurface.open
			case "closed":
				s.changes = make(chan struct{})
				close(s.changes)
				s.frames = make(chan []byte, 1)
				s.frames <- testPNG(t, 240, 1)
			}
			viewer, _, done := startWindowWithPolicy(t, p, open)
			if mode == "closed" {
				if _, err := readPacket(viewer, maxImageBytes); err != nil {
					t.Fatal(err)
				}
			}
			s.expectClosed(t, done, ErrInvalidSession, 0)
		})
	}
}

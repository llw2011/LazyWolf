package browserhost

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/homebrowser"
)

type fakeWorkerWindow struct {
	input  homebrowser.Input
	events chan struct{}
	closed atomic.Int32
}

func (w *fakeWorkerWindow) Apply(_ context.Context, in homebrowser.Input) error {
	w.input = in
	w.events <- struct{}{}
	return nil
}
func (w *fakeWorkerWindow) Snapshot(context.Context) ([]byte, error) {
	return []byte(w.input.Text), nil
}
func (w *fakeWorkerWindow) Changes() <-chan struct{} { return w.events }
func (w *fakeWorkerWindow) Close() error             { w.closed.Add(1); return nil }

func TestWorkerRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	server, child := net.Pipe()
	defer server.Close()
	const url = "http://127.0.0.1:1234/index.html"
	policy, err := homebrowser.NewDynamicPolicy(url)
	if err != nil {
		t.Fatal(err)
	}
	size := homebrowser.Viewport{Width: 390, Height: 780}
	result := make(chan error, 1)
	window := &fakeWorkerWindow{events: make(chan struct{}, 1)}
	go func() {
		result <- serveWorker(child, func(_ context.Context, p homebrowser.Policy, v homebrowser.Viewport) (homebrowser.Surface, error) {
			if p.StartURL() != url || !p.Dynamic() || v != size {
				return nil, homebrowser.ErrInvalidSession
			}
			return window, nil
		})
	}()
	wait := func() error {
		select {
		case err := <-result:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s, err := openWorker(ctx, policy, size, server, wait)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	in := homebrowser.Input{Kind: "text", Text: "键入文字"}
	if err := s.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.(homebrowser.ChangingSurface).Changes():
	case <-ctx.Done():
		t.Fatal("no invalidation")
	}
	if data, err := s.Snapshot(ctx); err != nil || string(data) != in.Text {
		t.Fatal("unexpected worker reply", err)
	}
	if s.Close() != nil || s.Close() != nil || window.closed.Load() != 1 {
		t.Fatal("window or worker not closed exactly once")
	}
}

func TestWorkerRevokedDuringLaunch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server, child := net.Pipe()
	defer server.Close()
	started := make(chan struct{})
	childDone := make(chan struct{})
	go func() {
		defer close(childDone)
		_ = serveWorker(child, func(ctx context.Context, p homebrowser.Policy, _ homebrowser.Viewport) (homebrowser.Surface, error) {
			if !p.Dynamic() {
				close(started)
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
	}()
	p, err := homebrowser.NewPolicy("http://127.0.0.1:1234/")
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan error, 1)
	go func() {
		_, err := openWorker(ctx, p, homebrowser.Viewport{Width: 320, Height: 500}, server, func() error { <-childDone; return nil })
		out <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start")
	}
	cancel()
	select {
	case err := <-out:
		if err == nil {
			t.Fatal("worker accepted a revoked window")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation left launch blocked")
	}
}

func TestWorkerRejectsInvalidPackets(t *testing.T) {
	for _, tc := range []struct {
		reply bool
		kind  byte
		size  uint32
	}{
		{false, workerOpen, 0},
		{false, workerApply, devicecatalog.WindowInputMax + 1},
		{false, workerChanged, 0},
		{false, workerSnapshot, 1},
		{true, workerChanged, 1},
		{true, workerSnapshot, devicecatalog.WindowImageMax + 1},
		{true, workerApply, 1},
		{true, 0xff, 0},
	} {
		var header [5]byte
		header[0] = tc.kind
		binary.BigEndian.PutUint32(header[1:], tc.size)
		if _, err := readWorkerPacket(bytes.NewReader(header[:]), tc.reply); err != homebrowser.ErrFrame {
			t.Errorf("accepted illegal header or attempted to read body: %v", tc)
		}
	}
}

func TestWorkerRejectsSecondDestination(t *testing.T) {
	parent, child := net.Pipe()
	defer parent.Close()
	_ = parent.SetDeadline(time.Now().Add(2 * time.Second))
	window := &fakeWorkerWindow{}
	var opened atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- serveWorker(child, func(context.Context, homebrowser.Policy, homebrowser.Viewport) (homebrowser.Surface, error) {
			opened.Add(1)
			return window, nil
		})
	}()
	open := workerPacket{workerOpen, []byte("{\"URL\":\"http://127.0.0.1:1234/\",\"Size\":{\"width\":320,\"height\":500}}")}
	if open.write(parent) != nil {
		t.Fatal("failed to send first request")
	}
	if p, err := readWorkerPacket(parent, true); err != nil || p.kind != workerOpen {
		t.Fatal("failed to receive open acknowledgement")
	}
	if open.write(parent) != nil {
		t.Fatal("failed to send second request")
	}
	select {
	case err := <-done:
		if err == nil || opened.Load() != 1 || window.closed.Load() != 1 {
			t.Fatal("worker did not enforce the one-window limit")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not close on second request")
	}
}

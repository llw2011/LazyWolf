package devicecatalog

import (
	"bytes"
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestWindowHostPingMatchesOnlyCurrentPong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		host := HostWindowSocket(a)
		viewer := &WindowSocket{conn: b, client: true}
		go func() { _, _ = host.ReadMessage() }()

		const wait = time.Second
		ping := func(ctx context.Context, writeDelay time.Duration) ([]byte, <-chan error) {
			t.Helper()
			done := make(chan error, 1)
			go func() { done <- host.PingAndWait(ctx, wait) }()
			synctest.Wait()
			// The writer cannot finish until the peer reads from the pipe.
			time.Sleep(writeDelay)
			op, challenge, err := viewer.read()
			if err != nil || op != 9 || len(challenge) != 8 {
				t.Fatalf("expected ping, got opcode %d, error %v", op, err)
			}
			return challenge, done
		}
		pong := func(data []byte) {
			t.Helper()
			if err := viewer.write(10, data); err != nil {
				t.Fatal(err)
			}
		}

		// Queueing and writing take longer than the entire Pong budget.
		first, done := ping(context.Background(), 2*wait)
		pong(first)
		if err := <-done; err != nil {
			t.Fatalf("fast reply to a delayed write failed: %v", err)
		}
		second, done := ping(context.Background(), 0)
		if bytes.Equal(first, second) {
			t.Fatal("reused ping challenge")
		}
		start := time.Now()
		time.Sleep(wait / 2)
		pong(first)
		pong(nil)
		pong(append(bytes.Clone(second), 1))
		if err := <-done; err != context.DeadlineExceeded || time.Since(start) != wait {
			t.Fatalf("unrelated or duplicate pong changed deadline: %v after %v", err, time.Since(start))
		}
		ctx, cancel := context.WithCancel(context.Background())
		_, done = ping(ctx, 0)
		pong(second) // expired probe
		synctest.Wait()
		cancel()
		if err := <-done; err != context.Canceled {
			t.Fatalf("canceled probe: %v", err)
		}
	})
}

func TestWindowViewerEchoesHostPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		host := HostWindowSocket(a)
		viewer := &WindowSocket{conn: b, client: true}
		// Exercise the unmodified phone control-frame path. A Ping/Pong
		// exchange must not appear as a gesture or a page image.
		go func() { _, _ = host.ReadMessage() }()
		go func() { _, _ = viewer.ReadMessage() }()
		for range 2 {
			if err := host.PingAndWait(context.Background(), time.Second); err != nil {
				t.Fatalf("viewer did not echo ping: %v", err)
			}
		}
	})
}

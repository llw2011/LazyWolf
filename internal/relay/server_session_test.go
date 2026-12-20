//go:build !android

package relay

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type observedRelayConn struct {
	net.Conn
	onClose func()
}

func (c *observedRelayConn) Close() error {
	defer c.onClose()
	return c.Conn.Close()
}

// Run the real TLS server and UDP hub on loopback. A reader is already
// waiting as the next writer connects, just as in PathBind.tlsReceive.
func TestDeviceSessionReauthenticatesAfterDisconnect(t *testing.T) {
	hubAP, hub := startHubUDP(t)
	srv, pin, secret := startTestServer(t, hubAP, false, nil)
	closed := make(chan struct{})
	onClose := sync.OnceFunc(func() { close(closed) })
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &observedRelayConn{c, onClose}, nil
	}
	id, err := NewNodeID()
	if err != nil {
		t.Fatal(err)
	}
	dev := NewLazyDeviceSession(srv.TLSAddr().String(), pin, id, secret, dial)
	defer dev.Close()
	var last []byte
	var previous func() bool
	exchange := func(reader <-chan frameResult, seq byte) {
		t.Helper()
		packet := []byte{4, seq}
		if previous != nil && previous() {
			t.Fatal("retired TLS connection still marked current")
		}
		current, err := dev.SendDATAWithReconnect(packet)
		if err != nil {
			t.Fatal(err)
		}
		if seq == 1 && current != nil || seq > 1 && (current == nil || !current()) {
			t.Fatal("incorrect reconnect signal")
		}
		previous = current
		next := dev.Welcome().Token
		if len(next) != TokenSize || bytes.Equal(next, last) {
			t.Fatal("new connection did not receive a fresh WELCOME")
		}
		last = next
		_ = hub.SetReadDeadline(time.Now().Add(4 * time.Second))
		var buf [64]byte
		n, from, err := hub.ReadFromUDPAddrPort(buf[:])
		if err != nil || !bytes.Equal(buf[:n], packet) {
			t.Fatalf("hub did not receive packet %d: %v", seq, err)
		}
		reply := []byte{5, seq}
		if _, err := hub.WriteToUDPAddrPort(reply, from); err != nil {
			t.Fatal(err)
		}
		got := waitFrame(t, reader)
		if got.err != nil || got.typ != FrameData || !bytes.Equal(got.payload, reply) {
			t.Fatalf("reader did not receive reply %d: %v", seq, got.err)
		}
	}
	exchange(readAsync(dev.client), 1)
	reader := readAsync(dev.client)
	srv.mu.Lock()
	old := srv.byNode[id]
	srv.mu.Unlock()
	if old == nil {
		t.Fatal("device did not register")
	}
	old.close()
	select {
	case <-closed:
	case <-time.After(4 * time.Second):
		t.Fatal("reader did not detect server disconnect")
	}
	if dev.Welcome().Token != nil {
		t.Fatal("retained WELCOME from disconnected stream")
	}
	dev.client.ResetBackoff()
	exchange(reader, 2)
	reader = readAsync(dev.client)
	dev.ResetTransport()
	if err := dev.EnsureAuth(t.Context()); err != nil {
		t.Fatal(err)
	}
	exchange(reader, 3)
	dev.Interrupt()
	dev.ResetTransport()
	if !errors.Is(dev.SendDATA([]byte{4}), ErrInterrupted) {
		t.Fatal("network change re-enabled an interrupted bind")
	}
	dev.ClearInterrupt()
	exchange(readAsync(dev.client), 4)
	if current, err := dev.SendDATAWithReconnect([]byte{4, 5}); err != nil || current != nil {
		t.Fatal("unexpected repeat reconnect signal")
	}
}

// Even if a dialer is slow to unwind after cancellation, its completion
// must not delay or poison a new connection on the replacement network.
func TestDeviceResetDuringDial(t *testing.T) {
	hubAP, _ := startHubUDP(t)
	srv, pin, secret := startTestServer(t, hubAP, false, nil)
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var calls atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			close(cancelled)
			<-release
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	dev := NewLazyDeviceSession(srv.TLSAddr().String(), pin, NodeID{}, secret, dial)
	defer dev.Close()
	first := make(chan error, 1)
	go func() { first <- dev.SendDATA([]byte{1}) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first dial did not start")
	}
	dev.ResetTransport()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("network change did not cancel the dial")
	}
	second := make(chan error, 1)
	go func() { second <- dev.SendDATA([]byte{2}) }()
	select {
	case err := <-second:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replacement connection waited for the stale dial")
	}
	welcome := dev.Welcome()
	unblock()
	select {
	case err := <-first:
		if !errors.Is(err, ErrInterrupted) {
			t.Fatalf("stale dial returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stale dial did not finish")
	}
	if err := dev.SendDATA([]byte{3}); err != nil || calls.Load() != 2 ||
		len(welcome.Token) != TokenSize || !bytes.Equal(welcome.Token, dev.Welcome().Token) {
		t.Fatalf("stale dial disturbed the replacement connection: %v", err)
	}
}

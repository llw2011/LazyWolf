package relay

import (
	"errors"
	"net"
	"testing"
	"time"

	"lazywolf/internal/tlspin"
)

func TestLazyDeviceSessionInterruptUnblocksReadFrame(t *testing.T) {
	d := NewLazyDeviceSession("127.0.0.1:1", tlspin.Pin{}, NodeID{}, make([]byte, SecretSize), nil)
	got := make(chan error, 1)
	go func() {
		_, _, err := d.ReadFrame()
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("ReadFrame returned before Interrupt: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	d.Interrupt()
	select {
	case err := <-got:
		if !errors.Is(err, ErrInterrupted) {
			t.Fatalf("Interrupt: err=%v, want ErrInterrupted", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Interrupt did not unblock ReadFrame")
	}
	got2 := make(chan error, 1)
	go func() {
		_, _, err := d.ReadFrame()
		got2 <- err
	}()
	d.ClearInterrupt()
	select {
	case err := <-got2:
		t.Fatalf("ReadFrame returned after ClearInterrupt without sess: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	_ = d.Close()
	select {
	case err := <-got2:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Close: err=%v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock ReadFrame")
	}
}

func TestDeviceResetDuringWelcome(t *testing.T) {
	addr, pin, conns := echoFrameServer(t)
	dev := NewLazyDeviceSession(addr, pin, NodeID{}, make([]byte, SecretSize), nil)
	defer dev.Close()
	reader := readAsync(dev.client)
	sending := make(chan error, 1)
	go func() { sending <- dev.SendDATA([]byte{1}) }()
	var server net.Conn
	select {
	case server = <-conns:
	case <-time.After(4 * time.Second):
		t.Fatal("no TLS connection")
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(4 * time.Second))
	if f, err := readOneFrame(server); err != nil || f.Type != FrameHello {
		t.Fatalf("expected HELLO before DATA: %v", err)
	}
	dev.client.mu.Lock()
	published := dev.client.conn != nil
	dev.client.mu.Unlock()
	if published {
		t.Fatal("reader could consume WELCOME before device authentication")
	}
	dev.ResetTransport()
	select {
	case err := <-sending:
		if !errors.Is(err, ErrInterrupted) {
			t.Fatalf("pending HELLO returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("network change did not interrupt WELCOME read")
	}
	_ = dev.Close()
	if got := waitFrame(t, reader); !errors.Is(got.err, net.ErrClosed) {
		t.Fatalf("reader left before Close: %v", got.err)
	}
}

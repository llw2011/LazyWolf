//go:build !android

package relay

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"lazywolf/internal/authguard"
	"lazywolf/internal/tlspin"
)

// Stop between TLS and HELLO. Completing TLS also synchronizes with the
// server's admission check, so the tests need no sleeps or polling.
func pendingHello(t *testing.T, srv *Server, pin tlspin.Pin) *tls.Conn {
	t.Helper()
	cfg := tlspin.TLSConfig(pin)
	cfg.NextProtos = []string{ALPN}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", srv.TLSAddr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestRelayHelloThrottlesFailuresWithoutDroppingSession(t *testing.T) {
	hubAP, hub := startHubUDP(t)
	srv, pin, secret := startTestServer(t, hubAP, false, nil)
	active := dialDeviceTo(t, srv, pin, secret)
	wrong := bytes.Clone(secret)
	wrong[0] ^= 1
	addr := srv.TLSAddr().String()
	for range 12 {
		_, err := DialDevice(t.Context(), addr, pin, active.nodeID, wrong, nil)
		if !errors.Is(err, ErrBadAuth) {
			t.Fatalf("credential rejection: %v", err)
		}
	}
	if conn, err := DialDevice(t.Context(), addr, pin, active.nodeID, secret, nil); err == nil {
		conn.Close()
		t.Fatal("cooldown admitted a new handshake")
	}
	if got := srv.AuthenticationStats(); got.Failed != 12 || got.Throttled != 1 || got.Pending != 0 {
		t.Fatalf("unexpected authentication counts: %+v", got)
	}
	if srv.DeviceCount() != 1 {
		t.Fatal("a rejected HELLO affected an authenticated session")
	}
	if err := active.SendDATA([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	hub.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	if n, _, err := hub.ReadFromUDPAddrPort(buf); err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("existing session stopped forwarding: %v", err)
	}
}

func TestRelayHelloCapacityAndClose(t *testing.T) {
	hubAP, _ := startHubUDP(t)
	srv, pin, _ := startTestServer(t, hubAP, false, nil)
	for range 8 {
		pendingHello(t, srv, pin)
	}
	// The next connection must be turned away before the TLS handshake.
	cfg := tlspin.TLSConfig(pin)
	cfg.NextProtos = []string{ALPN}
	if c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", srv.TLSAddr().String(), cfg); err == nil {
		c.Close()
		t.Fatal("over-capacity handshake completed")
	}
	if got := srv.AuthenticationStats(); got.Pending != 8 || got.Busy != 1 || got.Failed != 0 {
		t.Fatalf("unexpected capacity counts: %+v", got)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown waited for the HELLO deadline")
	}
	if got := srv.AuthenticationStats(); got.Pending != 0 || got.Failed != 0 {
		t.Fatalf("shutdown left a slot or charged a failed credential: %+v", got)
	}
}

func TestRelayHelloSharedEntryHasSeparateBudget(t *testing.T) {
	hubAP, _ := startHubUDP(t)
	srv, pin, secret := startTestServer(t, hubAP, false, nil)
	// Put the direct listener's peer on cooldown. Traffic forwarded through
	// the home entry can have that same peer address for unrelated clients.
	for range 12 {
		ticket, _ := srv.hellos.Begin("127.0.0.1:50000", false)
		if ticket == nil {
			t.Fatal("unexpected direct admission failure")
		}
		ticket.Finish(authguard.Invalid)
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", srv.cfg.TLSConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		tc := c.(*tls.Conn)
		if tc.Handshake() != nil {
			tc.Close()
			return
		}
		srv.ServeDeviceTLS(tc)
	}()
	secret[0] ^= 1
	if _, err := DialDevice(t.Context(), ln.Addr().String(), pin, NodeID{}, secret, nil); !errors.Is(err, ErrBadAuth) {
		t.Fatalf("reverse stream did not reach HELLO credential check: %v", err)
	}
	<-done
	if got := srv.AuthenticationStats(); got.Failed != 13 || got.Throttled != 0 || got.Pending != 0 {
		t.Fatalf("reverse HELLO was not charged to the shared budget: %+v", got)
	}
}

func TestRelayHelloMalformedTimeoutAndDisconnect(t *testing.T) {
	hubAP, _ := startHubUDP(t)
	srv, pin, secret := startTestServer(t, hubAP, false, nil)
	c := pendingHello(t, srv, pin)
	frame, err := EncodeFrame(nil, FrameHello, 0, []byte{Version})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAll(c, frame); err != nil {
		t.Fatal(err)
	}
	if r, err := readOneFrame(c); err != nil || r.Type != FrameErr || !bytes.Equal(r.Payload, []byte{1}) {
		t.Fatalf("malformed HELLO rejected incorrectly: %v", err)
	}
	if got := srv.AuthenticationStats(); got.Failed != 1 || got.Pending != 0 {
		t.Fatalf("malformed HELLO counts: %+v", got)
	}

	c = pendingHello(t, srv, pin)
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := readOneFrame(c); !errors.Is(err, io.EOF) {
		t.Fatalf("orderly disconnect: %v", err)
	}
	if got := srv.AuthenticationStats(); got.Failed != 1 || got.Pending != 0 {
		t.Fatalf("early disconnect counted as a credential failure: %+v", got)
	}

	c = pendingHello(t, srv, pin)
	srv.mu.Lock()
	for raw := range srv.pending {
		raw.SetReadDeadline(time.Now())
	}
	srv.mu.Unlock()
	if _, err := readOneFrame(c); !errors.Is(err, io.EOF) {
		t.Fatalf("deadline did not close HELLO: %v", err)
	}
	if got := srv.AuthenticationStats(); got.Failed != 2 || got.Pending != 0 {
		t.Fatalf("timed out HELLO counts: %+v", got)
	}
	dialDeviceTo(t, srv, pin, secret)
	if got := srv.AuthenticationStats(); got.Pending != 0 {
		t.Fatal("active device still consumes handshake capacity")
	}
}

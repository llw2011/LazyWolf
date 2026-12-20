package relay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"lazywolf/internal/tlspin"
)

func testPinnedServer(t *testing.T) (addr string, pin tlspin.Pin, closeFn func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lwrp-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pin = tlspin.Of(cert)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// tls.Listener.Accept does not handshake; do it here so the
			// client's handshake completes before the test takes the conn.
			if err := c.(*tls.Conn).Handshake(); err != nil {
				_ = c.Close()
				continue
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String(), pin, func() { _ = ln.Close(); <-done }
}

func TestClientSendDATALazyConnect(t *testing.T) {
	addr, pin, closeFn := testPinnedServer(t)
	defer closeFn()
	c := &Client{Addr: addr, Pin: pin}
	defer c.Close()
	if err := c.SendDATA([]byte{4, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
}

func TestClientRejectsZeroPin(t *testing.T) {
	c := &Client{Addr: "127.0.0.1:1"}
	if err := c.SendDATA([]byte{1}); err != tlspin.ErrNoPin {
		t.Fatalf("got %v", err)
	}
}

// echoFrameServer accepts TLS connections and records them so the test can
// write LWRP frames back to the client.
func echoFrameServer(t *testing.T) (addr string, pin tlspin.Pin, conns <-chan net.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "lwrp-read-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// tls.Listener.Accept does not handshake; do it here so the
			// client's handshake completes before the test takes the conn.
			if err := c.(*tls.Conn).Handshake(); err != nil {
				_ = c.Close()
				continue
			}
			ch <- c
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), tlspin.Of(cert), ch
}

type frameResult struct {
	typ     uint8
	payload []byte
	err     error
}

func readAsync(c *Client) <-chan frameResult {
	ch := make(chan frameResult, 1)
	go func() {
		typ, p, err := c.ReadFrame()
		ch <- frameResult{typ, p, err}
	}()
	return ch
}

func waitFrame(t *testing.T, ch <-chan frameResult) frameResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("ReadFrame did not return")
	}
	return frameResult{}
}

// TestClientReadFrameWaitsForLazyConnect: ReadFrame started before any
// connection blocks (does not dial, does not fail) until SendDATA connects,
// then returns the frame the server writes.
func TestClientReadFrameWaitsForLazyConnect(t *testing.T) {
	addr, pin, conns := echoFrameServer(t)
	c := &Client{Addr: addr, Pin: pin}
	defer c.Close()

	got := readAsync(c)
	select {
	case r := <-got:
		t.Fatalf("ReadFrame returned before a connection existed: %+v", r)
	case sc := <-conns:
		t.Fatalf("ReadFrame dialed on its own: %v", sc.RemoteAddr())
	case <-time.After(200 * time.Millisecond):
	}

	if err := c.SendDATA([]byte{4, 1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	var sc net.Conn
	select {
	case sc = <-conns:
	case <-time.After(10 * time.Second):
		t.Fatal("no server connection")
	}
	defer sc.Close()
	f, err := EncodeFrame(nil, FrameData, 0, []byte{4, 9, 9})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sc.Write(f); err != nil {
		t.Fatal(err)
	}
	r := waitFrame(t, got)
	if r.err != nil || r.typ != FrameData || !bytes.Equal(r.payload, []byte{4, 9, 9}) {
		t.Fatalf("ReadFrame: typ=%x payload=%x err=%v", r.typ, r.payload, r.err)
	}
}

// TestClientReadFrameInterruptAndClose: Interrupt unblocks a waiting reader
// with ErrInterrupted and leaves the client usable; Close unblocks with
// net.ErrClosed.
func TestClientReadFrameInterruptAndClose(t *testing.T) {
	c := &Client{Addr: "127.0.0.1:1"}
	got := readAsync(c)
	c.Interrupt()
	if r := waitFrame(t, got); !errors.Is(r.err, ErrInterrupted) {
		t.Fatalf("interrupt: err=%v", r.err)
	}
	got = readAsync(c)
	_ = c.Close()
	if r := waitFrame(t, got); !errors.Is(r.err, net.ErrClosed) {
		t.Fatalf("close: err=%v", r.err)
	}
}

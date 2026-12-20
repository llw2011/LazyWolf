package wgnet

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"lazywolf/internal/relay"
	"lazywolf/internal/tlspin"
)

type fakeStream struct {
	mu     sync.Mutex
	cond   *sync.Cond
	closed bool
	got    [][]byte
	err    error
}

func (s *fakeStream) SendDATA(p []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.got = append(s.got, append([]byte(nil), p...))
	return nil
}

// ReadFrame blocks until the fake is closed, like a stream with no traffic.
func (s *fakeStream) ReadFrame() (uint8, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for !s.closed {
		if s.cond == nil {
			s.cond = sync.NewCond(&s.mu)
		}
		s.cond.Wait()
	}
	return 0, nil, net.ErrClosed
}

func (s *fakeStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.cond != nil {
		s.cond.Broadcast()
	}
	return nil
}

func (s *fakeStream) packets() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.got))
	copy(out, s.got)
	return out
}

func openPath(t *testing.T, tap func([]byte, netip.AddrPort) bool, dial func() (DataStream, error)) (*PathBind, conn.ReceiveFunc, uint16) {
	t.Helper()
	inner := &UDPBind{Addr: loopback}
	pb := &PathBind{Inner: inner, Tap: tap, TLSDial: dial}
	fns, port, err := pb.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pb.Close() })
	pb.Raw = inner.UDPConn()
	if pb.Raw == nil {
		t.Fatal("UDPConn nil after Open")
	}
	return pb, fns[0], port
}

func recvOne(t *testing.T, recv conn.ReceiveFunc) (payload []byte, from netip.AddrPort) {
	t.Helper()
	bufs := [][]byte{make([]byte, 2048)}
	sizes := make([]int, 1)
	eps := make([]conn.Endpoint, 1)
	n, err := recv(bufs, sizes, eps)
	if err != nil || n != 1 {
		t.Fatalf("recv: n=%d err=%v", n, err)
	}
	return append([]byte(nil), bufs[0][:sizes[0]]...), endpointAddrPort(eps[0])
}

func TestPathBindTapConsumes(t *testing.T) {
	var mu sync.Mutex
	var tapped [][]byte
	tap := func(p []byte, _ netip.AddrPort) bool {
		if len(p) > 0 && p[0] == 'T' {
			mu.Lock()
			tapped = append(tapped, append([]byte(nil), p...))
			mu.Unlock()
			return true
		}
		return false
	}
	_, recv, port := openPath(t, tap, nil)
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })

	if _, err := c.WriteToUDP([]byte("TAP-1"), dst); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WriteToUDP([]byte("ok-wg"), dst); err != nil {
		t.Fatal(err)
	}
	got, _ := recvOne(t, recv)
	if !bytes.Equal(got, []byte("ok-wg")) {
		t.Fatalf("wg saw %q, want ok-wg (tap should have consumed TAP-1)", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tapped) != 1 || !bytes.Equal(tapped[0], []byte("TAP-1")) {
		t.Fatalf("tapped=%v", tapped)
	}
}

func TestPathBindTLSEndpoint(t *testing.T) {
	fs := &fakeStream{}
	pb, _, _ := openPath(t, nil, func() (DataStream, error) { return fs, nil })
	ep, err := pb.ParseEndpoint("relay-tls://127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ep.(*tlsEndpoint); !ok {
		t.Fatalf("endpoint type %T", ep)
	}
	pkt := []byte{4, 1, 2, 3} // pretend WG transport
	if err := pb.Send([][]byte{pkt}, ep); err != nil {
		t.Fatal(err)
	}
	got := fs.packets()
	if len(got) != 1 || !bytes.Equal(got[0], pkt) {
		t.Fatalf("stream got %v", got)
	}
}

type reconnectStream struct{ fakeStream }

func (s *reconnectStream) SendDATAWithReconnect(packet []byte) (func() bool, error) {
	return func() bool { return true }, s.SendDATA(packet)
}

func TestPathBindReconnectOnlyForTransportData(t *testing.T) {
	fs := &reconnectStream{}
	pb, _, _ := openPath(t, nil, func() (DataStream, error) { return fs, nil })
	ep, err := pb.ParseEndpoint("relay-tls://127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	var notifications int
	pb.SetRelayReconnect(func(current func() bool) {
		if !current() {
			t.Fatal("notification lost connection identity")
		}
		notifications++
	})
	for _, p := range []struct {
		kind byte
		size int
		want int
	}{{1, 148, 0}, {2, 92, 0}, {3, 64, 0}, {4, 4, 0}, {4, 32, 1}, {4, 48, 2}} {
		packet := make([]byte, p.size)
		packet[0] = p.kind
		if err := pb.Send([][]byte{packet}, ep); err != nil || notifications != p.want {
			t.Fatalf("kind=%d size=%d notifications=%d err=%v", p.kind, p.size, notifications, err)
		}
	}
}

func TestPathBindPassthrough(t *testing.T) {
	pb, recv, port := openPath(t, nil, nil)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	peerPort := peer.LocalAddr().(*net.UDPAddr).AddrPort().Port()

	ep, err := pb.ParseEndpoint(netip.AddrPortFrom(loopback, peerPort).String())
	if err != nil {
		t.Fatal(err)
	}
	out := []byte{9, 8, 7}
	if err := pb.Send([][]byte{out}, ep); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, from, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], out) {
		t.Fatalf("peer got %v", buf[:n])
	}
	if from.Port != int(port) {
		t.Fatalf("from port %d want %d", from.Port, port)
	}

	if _, err := peer.WriteToUDP([]byte("back"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}); err != nil {
		t.Fatal(err)
	}
	got, _ := recvOne(t, recv)
	if !bytes.Equal(got, []byte("back")) {
		t.Fatalf("recv %q", got)
	}
}

func TestPathBindUDPConnAccessor(t *testing.T) {
	b := &UDPBind{Addr: loopback}
	if b.UDPConn() != nil {
		t.Fatal("expected nil before Open")
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c := b.UDPConn()
	if c == nil {
		t.Fatal("nil after Open")
	}
	la := c.LocalAddr().(*net.UDPAddr).AddrPort()
	if la.Addr() != loopback {
		t.Fatalf("bound %v, want %v", la.Addr(), loopback)
	}
}

// tlsFrameServer is a local TLS 1.3 server on 127.0.0.1 whose accepted
// connections are handed to the test, which writes LWRP frames to them.
type tlsFrameServer struct {
	addr  string
	pin   tlspin.Pin
	conns chan net.Conn
}

func startTLSFrameServer(t *testing.T) *tlsFrameServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lwrp-pathbind-test"},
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
	s := &tlsFrameServer{addr: ln.Addr().String(), pin: tlspin.Of(cert), conns: make(chan net.Conn, 4)}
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
			s.conns <- c
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *tlsFrameServer) writeFrame(t *testing.T, c net.Conn, typ uint8, payload []byte) {
	t.Helper()
	f, err := relay.EncodeFrame(nil, typ, 0, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(f); err != nil {
		t.Fatal(err)
	}
}

type recvResult struct {
	n    int
	err  error
	data []byte
	ep   conn.Endpoint
}

func recvAsync(recv conn.ReceiveFunc) <-chan recvResult {
	ch := make(chan recvResult, 1)
	go func() {
		bufs := [][]byte{make([]byte, 2048)}
		sizes := make([]int, 1)
		eps := make([]conn.Endpoint, 1)
		n, err := recv(bufs, sizes, eps)
		r := recvResult{n: n, err: err}
		if err == nil && n > 0 {
			r.data = append([]byte(nil), bufs[0][:sizes[0]]...)
			r.ep = eps[0]
		}
		ch <- r
	}()
	return ch
}

func waitRecv(t *testing.T, ch <-chan recvResult) recvResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("receive function did not return")
	}
	return recvResult{}
}

// TestPathBindTLSInboundDATA: a DATA frame written by the local TLS server
// is delivered by PathBind's TLS receive function, with the relay-tls://
// marker as its endpoint; a non-DATA frame before it is not delivered.
// The TLS receive routine starts before any connection exists and blocks
// until the first send connects.
func TestPathBindTLSInboundDATA(t *testing.T) {
	srv := startTLSFrameServer(t)
	client := &relay.Client{Addr: srv.addr, Pin: srv.pin}
	defer client.Close()
	inner := &UDPBind{Addr: loopback}
	pb := &PathBind{Inner: inner, TLSDial: func() (DataStream, error) { return client, nil }}
	fns, _, err := pb.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(fns) != 2 {
		t.Fatalf("Open returned %d receive functions, want UDP + TLS", len(fns))
	}
	tlsRecv := fns[len(fns)-1]
	ep, err := pb.ParseEndpoint("relay-tls://" + srv.addr)
	if err != nil {
		t.Fatal(err)
	}

	got := recvAsync(tlsRecv)

	// Lazy connect: the first send opens the TLS connection.
	if err := pb.Send([][]byte{{4, 0, 0, 0}}, ep); err != nil {
		t.Fatal(err)
	}
	var sc net.Conn
	select {
	case sc = <-srv.conns:
	case <-time.After(10 * time.Second):
		t.Fatal("server did not accept the TLS connection")
	}
	defer sc.Close()

	srv.writeFrame(t, sc, relay.FramePing, nil)
	srv.writeFrame(t, sc, relay.FrameWelcome, []byte("welcome"))
	wg := []byte{4, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	srv.writeFrame(t, sc, relay.FrameData, wg)

	r := waitRecv(t, got)
	if r.err != nil || r.n != 1 {
		t.Fatalf("tls recv: n=%d err=%v", r.n, r.err)
	}
	if !bytes.Equal(r.data, wg) {
		t.Fatalf("tls recv delivered %x, want DATA payload %x", r.data, wg)
	}
	if _, ok := r.ep.(*tlsEndpoint); !ok || r.ep.DstToString() != "relay-tls://"+srv.addr {
		t.Fatalf("endpoint %T %q, want relay-tls marker", r.ep, r.ep.DstToString())
	}

	// Closing the bind must unblock the TLS receive routine.
	next := recvAsync(tlsRecv)
	if err := pb.Close(); err != nil {
		t.Fatal(err)
	}
	r = waitRecv(t, next)
	if !errors.Is(r.err, net.ErrClosed) {
		t.Fatalf("after Close: err=%v, want net.ErrClosed", r.err)
	}
}

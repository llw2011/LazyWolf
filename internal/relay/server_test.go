//go:build !android

package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/tlspin"
)

func testRelayCert(t *testing.T) (tls.Certificate, tlspin.Pin) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lwrp-relay"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, tlspin.Of(cert)
}

func startHubUDP(t *testing.T) (netip.AddrPort, *net.UDPConn) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.LocalAddr().(*net.UDPAddr).AddrPort(), c
}

func startTestServer(t *testing.T, hub netip.AddrPort, withUDP bool, hubTLS HubTLSLeg) (*Server, tlspin.Pin, []byte) {
	t.Helper()
	cert, pin := testRelayCert(t)
	secret, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServerConfig{
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}},
		TLSListen:  "127.0.0.1:0",
		HubLeg:     hub,
		HubTLS:     hubTLS,
		SecretHash: HashSecret(secret),
	}
	if withUDP {
		cfg.UDPListenA = "127.0.0.1:0"
		cfg.UDPListenB = "127.0.0.1:0"
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, pin, secret
}

func dialDeviceTo(t *testing.T, srv *Server, pin tlspin.Pin, secret []byte) *DeviceSession {
	t.Helper()
	id, err := NewNodeID()
	if err != nil {
		t.Fatal(err)
	}
	addr := srv.TLSAddr().String()
	s, err := DialDevice(context.Background(), addr, pin, id, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// TestSwitchDeviceTLSToHub: device DATA over TLS reaches the hub UDP leg
// from the per-device forward socket; hub replies return as TLS DATA.
func TestSwitchDeviceTLSToHub(t *testing.T) {
	hubAP, hub := startHubUDP(t)
	srv, pin, secret := startTestServer(t, hubAP, false, nil)
	dev := dialDeviceTo(t, srv, pin, secret)

	wgPkt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := dev.SendDATA(wgPkt); err != nil {
		t.Fatal(err)
	}
	_ = hub.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, from, err := hub.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], wgPkt) {
		t.Fatalf("hub got %x", buf[:n])
	}
	if !from.Addr().IsLoopback() || from.Port() == 0 {
		t.Fatalf("forward source %v", from)
	}
	reply := []byte{9, 9, 9, 9}
	if _, err := hub.WriteToUDPAddrPort(reply, from); err != nil {
		t.Fatal(err)
	}
	typ, payload, err := readDeviceDATA(t, dev)
	if err != nil || typ != FrameData || !bytes.Equal(payload, reply) {
		t.Fatalf("device got typ=%x payload=%x err=%v", typ, payload, err)
	}
}

func readDeviceDATA(t *testing.T, dev *DeviceSession) (uint8, []byte, error) {
	t.Helper()
	type result struct {
		typ uint8
		p   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		typ, p, err := dev.ReadFrame()
		ch <- result{typ, p, err}
	}()
	select {
	case r := <-ch:
		return r.typ, r.p, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrame timeout")
		return 0, nil, nil
	}
}

// TestSwitchDeviceUDPToHub: after TLS auth + PING registration, bare WG
// datagrams on UDP A reach the hub; replies go back to the UDP source.
func TestSwitchDeviceUDPToHub(t *testing.T) {
	hubAP, hub := startHubUDP(t)
	srv, pin, secret := startTestServer(t, hubAP, true, nil)
	dev := dialDeviceTo(t, srv, pin, secret)
	w := dev.Welcome()
	if !w.UDPA.IsValid() || w.UDPA.Port() == 0 {
		t.Fatalf("UDPA %v", w.UDPA)
	}
	if err := dev.DeclareLeg(LegUDP); err != nil {
		t.Fatal(err)
	}

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var nonce [NonceSize]byte
	copy(nonce[:], []byte("nonceUDP"))
	ping, err := EncodePING(nonce, 1, w.Token)
	if err != nil {
		t.Fatal(err)
	}
	msg := EncodeUDP(nil, UDPPing, ping)
	if _, err := pc.WriteToUDPAddrPort(msg, w.UDPA); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	u, err := ParseUDP(buf[:n])
	if err != nil || u.Type != UDPPong {
		t.Fatalf("want PONG: %v %v", u, err)
	}

	wgPkt := []byte{4, 4, 4, 4}
	if _, err := pc.WriteToUDPAddrPort(wgPkt, w.UDPA); err != nil {
		t.Fatal(err)
	}
	_ = hub.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, from, err := hub.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], wgPkt) {
		t.Fatalf("hub got %x", buf[:n])
	}
	reply := []byte{5, 5, 5, 5}
	if _, err := hub.WriteToUDPAddrPort(reply, from); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err = pc.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], reply) {
		t.Fatalf("device UDP got %x", buf[:n])
	}
}

type memHubTLS struct {
	mu   sync.Mutex
	fn   func(NodeID, []byte)
	got  []hubMsg
	wait chan struct{}
}

type hubMsg struct {
	id NodeID
	wg []byte
}

func (h *memHubTLS) SendToHub(id NodeID, wg []byte) error {
	h.mu.Lock()
	h.got = append(h.got, hubMsg{id, append([]byte(nil), wg...)})
	if h.wait != nil {
		select {
		case h.wait <- struct{}{}:
		default:
		}
	}
	h.mu.Unlock()
	return nil
}

func (h *memHubTLS) SetDeviceHandler(fn func(NodeID, []byte)) {
	h.mu.Lock()
	h.fn = fn
	h.mu.Unlock()
}

func (h *memHubTLS) push(id NodeID, wg []byte) {
	h.mu.Lock()
	fn := h.fn
	h.mu.Unlock()
	if fn != nil {
		fn(id, wg)
	}
}

// TestSwitchHubTLSLeg: with HubTLS set, device DATA goes to the hub TLS
// leg as DATA{node_id}; hub push returns as device TLS DATA.
func TestSwitchHubTLSLeg(t *testing.T) {
	hub := &memHubTLS{wait: make(chan struct{}, 4)}
	// HubLeg still required as valid for NewServer when we also pass HubTLS;
	// use a dummy loopback port we never read.
	dummy, _ := startHubUDP(t)
	srv, pin, secret := startTestServer(t, dummy, false, hub)
	dev := dialDeviceTo(t, srv, pin, secret)
	id := dev.nodeID

	wgPkt := []byte{7, 7, 7}
	if err := dev.SendDATA(wgPkt); err != nil {
		t.Fatal(err)
	}
	select {
	case <-hub.wait:
	case <-time.After(3 * time.Second):
		t.Fatal("hub TLS did not receive")
	}
	hub.mu.Lock()
	if len(hub.got) != 1 || hub.got[0].id != id || !bytes.Equal(hub.got[0].wg, wgPkt) {
		t.Fatalf("hub got %+v", hub.got)
	}
	hub.mu.Unlock()

	reply := []byte{8, 8, 8}
	hub.push(id, reply)
	typ, payload, err := readDeviceDATA(t, dev)
	if err != nil || typ != FrameData || !bytes.Equal(payload, reply) {
		t.Fatalf("device got typ=%x payload=%x err=%v", typ, payload, err)
	}
}

// TestAllocPortIsolated: two devices get distinct forward ports; traffic
// does not cross.
func TestAllocPortIsolated(t *testing.T) {
	hubAP, hub := startHubUDP(t)
	srv, pin, secret := startTestServer(t, hubAP, false, nil)
	d1 := dialDeviceTo(t, srv, pin, secret)
	d2 := dialDeviceTo(t, srv, pin, secret)
	if err := d1.SendDATA([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := d2.SendDATA([]byte{2}); err != nil {
		t.Fatal(err)
	}
	_ = hub.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	var fromD1, fromD2 netip.AddrPort
	for i := 0; i < 2; i++ {
		n, from, err := hub.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case n == 1 && buf[0] == 1:
			fromD1 = from
		case n == 1 && buf[0] == 2:
			fromD2 = from
		default:
			t.Fatalf("unexpected hub pkt %x from %v", buf[:n], from)
		}
	}
	if !fromD1.IsValid() || !fromD2.IsValid() || fromD1 == fromD2 {
		t.Fatalf("ports d1=%v d2=%v", fromD1, fromD2)
	}
	// Reply to d1 forward port must land on d1 only.
	if _, err := hub.WriteToUDPAddrPort([]byte{0xaa}, fromD1); err != nil {
		t.Fatal(err)
	}
	typ, payload, err := readDeviceDATA(t, d1)
	if err != nil || !bytes.Equal(payload, []byte{0xaa}) {
		t.Fatalf("d1: typ=%x p=%x err=%v", typ, payload, err)
	}
	// d2 must not receive that reply.
	done := make(chan struct{})
	go func() {
		_, _, _ = d2.ReadFrame()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("d2 received cross-talk")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestHelloRejectsBadSecret(t *testing.T) {
	hubAP, _ := startHubUDP(t)
	srv, pin, _ := startTestServer(t, hubAP, false, nil)
	bad := bytes.Repeat([]byte{0x11}, SecretSize)
	id, _ := NewNodeID()
	_, err := DialDevice(context.Background(), srv.TLSAddr().String(), pin, id, bad, nil)
	if err != ErrBadAuth {
		t.Fatalf("got %v", err)
	}
}

func TestEncodeParseHelloWelcome(t *testing.T) {
	var id NodeID
	copy(id[:], "node-id!")
	secret := bytes.Repeat([]byte{0xab}, SecretSize)
	h, err := EncodeHello(RoleDevice, id, secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseHello(h)
	if err != nil || got.Role != RoleDevice || got.NodeID != id || !bytes.Equal(got.Secret, secret) {
		t.Fatalf("%+v %v", got, err)
	}
	token := bytes.Repeat([]byte{0xcd}, TokenSize)
	a := netip.MustParseAddrPort("127.0.0.1:1")
	b := netip.MustParseAddrPort("127.0.0.1:2")
	w, err := EncodeWelcome(a, b, token)
	if err != nil {
		t.Fatal(err)
	}
	pw, err := ParseWelcome(w)
	if err != nil || pw.UDPA != a || pw.UDPB != b || !bytes.Equal(pw.Token, token) {
		t.Fatalf("%+v %v", pw, err)
	}
}

var _ = io.Discard

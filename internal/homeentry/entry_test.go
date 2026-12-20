package homeentry

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/relay"
	"lazywolf/internal/tlspin"
)

func certificate(t *testing.T) (tls.Certificate, tlspin.Pin) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := tlspin.FromDER(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin
}

type fixture struct {
	entry  *Entry
	hub    *net.UDPConn
	addr   string
	pin    tlspin.Pin
	outer  tlspin.Pin
	secret []byte
	cancel context.CancelFunc
}

// Test with real nested TLS. The outer link and home have distinct keys.
func home(t *testing.T, handler http.Handler) *fixture {
	t.Helper()
	hub, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hub.Close() })
	secret, err := relay.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	cert, pin := certificate(t)
	entry, err := New(cert, handler, secret, hub.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	if err != nil {
		t.Fatal(err)
	}
	outerCert, outer := certificate(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{outerCert},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var workers sync.WaitGroup
	workers.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			workers.Go(func() { entry.ServeConn(ctx, c) })
		}
	})
	t.Cleanup(func() {
		cancel()
		ln.Close()
		entry.Close()
		workers.Wait()
	})
	return &fixture{entry, hub, ln.Addr().String(), pin, outer, secret, cancel}
}

func (f *fixture) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	d := tls.Dialer{Config: tlspin.TLSConfig(f.outer)}
	return d.DialContext(ctx, "tcp4", f.addr)
}

func (f *fixture) tlsClient(t *testing.T, cfg *tls.Config) *tls.Conn {
	t.Helper()
	c, err := f.dial(t.Context(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return tls.Client(c, cfg)
}

func TestEntryHTTPSAndDeviceShareOnePort(t *testing.T) {
	f := home(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Method != "GET" || r.URL.Path != "/api/device" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "catalog")
	}))
	web := f.tlsClient(t, tlspin.TLSConfig(f.pin))
	br := bufio.NewReader(web)
	get := func() {
		t.Helper()
		if _, err := io.WriteString(web, "GET /api/device HTTP/1.1\r\nHost: home.example\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != 200 || string(body) != "catalog" {
			t.Fatal("device HTTPS request failed")
		}
	}
	get()
	id, err := relay.NewNodeID()
	if err != nil {
		t.Fatal(err)
	}
	wrong := append([]byte(nil), f.secret...)
	wrong[0] ^= 1
	if _, err := relay.DialDevice(t.Context(), f.addr, f.pin, id, wrong, f.dial); !errors.Is(err, relay.ErrBadAuth) {
		t.Fatalf("bad credentials: %v", err)
	}
	dev, err := relay.DialDevice(t.Context(), f.addr, f.pin, id, f.secret, f.dial)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if err := dev.SendDATA([]byte("from device")); err != nil {
		t.Fatal(err)
	}
	f.hub.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 128)
	n, from, err := f.hub.ReadFromUDPAddrPort(buf)
	if err != nil || !from.Addr().IsLoopback() || !bytes.Equal(buf[:n], []byte("from device")) {
		t.Fatalf("unexpected hub delivery: %v", err)
	}
	if _, err := f.hub.WriteToUDPAddrPort([]byte("from hub"), from); err != nil {
		t.Fatal(err)
	}
	result := make(chan bool, 1)
	go func() {
		typ, payload, err := dev.ReadFrame()
		result <- err == nil && typ == relay.FrameData && string(payload) == "from hub"
	}()
	select {
	case ok := <-result:
		if !ok {
			t.Fatal("wrong device reply")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for hub reply")
	}
	get()
}

func TestEntryTLSVersions(t *testing.T) {
	f := home(t, http.NotFoundHandler())
	for _, tc := range []struct {
		proto   string
		version uint16
	}{
		{"http/1.1", tls.VersionTLS12},
		{"http/1.1", tls.VersionTLS13},
		{relay.ALPN, tls.VersionTLS13},
	} {
		t.Run(tc.proto+"/"+tls.VersionName(tc.version), func(t *testing.T) {
			cfg := tlspin.TLSConfig(f.pin)
			cfg.NextProtos = []string{tc.proto}
			cfg.MinVersion, cfg.MaxVersion = tc.version, tc.version
			if tc.version == tls.VersionTLS12 {
				cfg.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
			}
			c := f.tlsClient(t, cfg)
			if err := c.Handshake(); err != nil {
				t.Fatal(err)
			}
			state := c.ConnectionState()
			if state.Version != tc.version || state.NegotiatedProtocol != tc.proto {
				t.Fatalf("unexpected negotiation: %s %q", tls.VersionName(state.Version), state.NegotiatedProtocol)
			}
			if tc.version == tls.VersionTLS12 && state.CipherSuite != cfg.CipherSuites[0] {
				t.Fatalf("unexpected cipher: %s", tls.CipherSuiteName(state.CipherSuite))
			}
		})
	}
}

func TestEntryRejectsWrongProtocolAndDowngrade(t *testing.T) {
	f := home(t, http.NotFoundHandler())
	for _, tc := range []struct {
		protos  []string
		version uint16
	}{
		{[]string{"lazywolf-pair/1"}, tls.VersionTLS13},
		{[]string{relay.ALPN, "http/1.1"}, tls.VersionTLS13},
		{[]string{relay.ALPN}, tls.VersionTLS12},
		{[]string{"http/1.1"}, tls.VersionTLS11},
		{[]string{"http/1.1"}, tls.VersionTLS10},
	} {
		cfg := tlspin.TLSConfig(f.pin)
		cfg.NextProtos = tc.protos
		cfg.MinVersion, cfg.MaxVersion = tc.version, tc.version
		err := f.tlsClient(t, cfg).Handshake()
		if err == nil {
			t.Fatalf("accepted %q over %s", tc.protos, tls.VersionName(tc.version))
		}
		if tc.version < tls.VersionTLS13 && !strings.Contains(err.Error(), "remote error: tls: protocol version not supported") {
			t.Fatalf("expected version rejection for %q over %s: %v", tc.protos, tls.VersionName(tc.version), err)
		}
	}
	if f.entry.devices.DeviceCount() != 0 {
		t.Fatal("unauthenticated device admitted")
	}
}

func TestEntryDisconnectClosesHijackedStream(t *testing.T) {
	done := make(chan struct{})
	f := home(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "upgraded\n")
		_, _ = rw.ReadByte()
	}))
	web := f.tlsClient(t, tlspin.TLSConfig(f.pin))
	if _, err := io.WriteString(web, "GET /stream HTTP/1.1\r\nHost: home.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(web)
	if line, err := br.ReadString('\n'); err != nil || line != "upgraded\n" {
		t.Fatalf("hijack failed: %v", err)
	}
	f.cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("hijacked handler did not stop on link loss")
	}
}

func TestEntryCloseInterruptsHandshake(t *testing.T) {
	f := home(t, http.NotFoundHandler())
	c, err := f.dial(t.Context(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	done := make(chan error, 1)
	go func() { done <- f.entry.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown blocked on inner TLS handshake")
	}
}

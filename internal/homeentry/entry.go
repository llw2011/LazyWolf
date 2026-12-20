// Package homeentry terminates the device's original TLS session inside the
// home, after the independent relay has forwarded its opaque byte stream.
package homeentry

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"lazywolf/internal/authguard"
	"lazywolf/internal/relay"
)

// Entry belongs to one home. It owns no listener on a network interface.
type Entry struct {
	config  *tls.Config
	handler http.Handler
	devices *relay.Server

	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New requires the dedicated device-only HTTP handler. The only UDP
// destination is this home's WireGuard socket on IPv4 loopback.
func New(cert tls.Certificate, handler http.Handler, secret []byte, wgPort uint16) (*Entry, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || handler == nil || wgPort == 0 ||
		len(secret) != relay.SecretSize || [relay.SecretSize]byte(secret) == [relay.SecretSize]byte{} {
		return nil, errors.New("home entry: incomplete configuration")
	}
	devices, err := relay.NewServer(relay.ServerConfig{
		HubLeg:     netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), wgPort),
		SecretHash: relay.HashSecret(secret),
	})
	if err != nil {
		return nil, err
	}
	if err := devices.Start(); err != nil {
		return nil, err
	}
	web := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}
	lwrp := web.Clone()
	lwrp.MinVersion = tls.VersionTLS13
	lwrp.NextProtos = []string{relay.ALPN}
	cfg := &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		protos := hello.SupportedProtos
		switch {
		case len(protos) == 1 && protos[0] == relay.ALPN:
			return lwrp, nil
		case len(protos) == 0 || (!slices.Contains(protos, relay.ALPN) && slices.Contains(protos, "http/1.1")):
			return web, nil
		default:
			return nil, errors.New("home entry: unexpected protocol")
		}
	}}
	ctx, cancel := context.WithCancel(context.Background())
	return &Entry{config: cfg, handler: handler, devices: devices, ctx: ctx, cancel: cancel}, nil
}

// ServeConn takes ownership of a single reverse stream. It blocks for the
// stream's lifetime, including HTTP keep-alive and hijacked WebSockets.
func (e *Entry) ServeConn(parent context.Context, raw net.Conn) {
	e.mu.Lock()
	if e.ctx.Err() != nil || parent.Err() != nil {
		e.mu.Unlock()
		_ = raw.Close()
		return
	}
	e.wg.Add(1)
	e.mu.Unlock()
	defer e.wg.Done()

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer context.AfterFunc(e.ctx, cancel)()
	stream := &oneStream{Conn: raw, done: make(chan struct{})}
	defer stream.Close()
	defer context.AfterFunc(ctx, func() { _ = stream.Close() })()

	c := tls.Server(stream, e.config)
	if c.SetDeadline(time.Now().Add(10*time.Second)) != nil || c.HandshakeContext(ctx) != nil ||
		c.SetDeadline(time.Time{}) != nil {
		return
	}
	switch c.ConnectionState().NegotiatedProtocol {
	case relay.ALPN:
		e.devices.ServeDeviceTLS(c)
	case "", "http/1.1":
		stream.session = c
		srv := &http.Server{
			Handler:           e.handler,
			BaseContext:       func(net.Listener) context.Context { return ctx },
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    32 << 10,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		_ = srv.Serve(stream)
	}
}

// AuthenticationStats only covers device HELLOs, not web requests.
func (e *Entry) AuthenticationStats() authguard.Stats {
	return e.devices.AuthenticationStats()
}

// Close also interrupts half-open handshakes and hijacked HTTP connections.
func (e *Entry) Close() error {
	e.mu.Lock()
	e.cancel()
	e.mu.Unlock()
	e.wg.Wait()
	return e.devices.Close()
}

// oneStream lets net/http handle a single already-negotiated *tls.Conn,
// including request.TLS, context cancellation and protocol upgrades. Closing
// the underlying stream releases Accept even after the handler hijacks it.
type oneStream struct {
	net.Conn
	session *tls.Conn
	once    sync.Once
	done    chan struct{}
}

func (s *oneStream) Addr() net.Addr { return s.LocalAddr() }

func (s *oneStream) Accept() (net.Conn, error) {
	if c := s.session; c != nil {
		s.session = nil
		return c, nil
	}
	<-s.done
	return nil, net.ErrClosed
}

func (s *oneStream) Close() error {
	var err error
	s.once.Do(func() {
		_ = s.Conn.SetDeadline(time.Now())
		err = s.Conn.Close()
		close(s.done)
	})
	return err
}

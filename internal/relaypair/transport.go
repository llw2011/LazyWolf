package relaypair

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"time"

	"lazywolf/internal/tlspin"
)

// Enrolment, checks and home-initiated return streams share a dedicated
// ALPN. This control endpoint never serves an administrative HTTP session.
const (
	protocol          = "lazywolf-pair/1"
	timeout           = 10 * time.Second
	enrol        byte = 1
	confirm      byte = 2
	attach       byte = 3
	checkBinding byte = 4
)

// Service owns the listener-side TLS configuration. The listener is supplied
// by the caller, so constructing a Service never opens a network port.
type Service struct {
	registry *Registry
	target   Target
	tls      *tls.Config
}

// Serve runs only the independent pairing endpoint. The process selecting
// the relay role owns the bind address. Never bind one in the home role.
// Shutdown closes the listener and interrupts all incomplete handshakes.
func (s *Service) Serve(ctx context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	var group sync.WaitGroup
	defer func() {
		cancel()
		if stop() {
			listener.Close()
		}
		group.Wait()
	}()
	slots := make(chan struct{}, 32)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return ErrUnavailable
		}
		select {
		case slots <- struct{}{}:
			group.Go(func() {
				defer func() { <-slots }()
				_ = s.ServeConn(ctx, conn)
			})
		default:
			conn.Close()
		}
	}
}

func NewService(address string, cert tls.Certificate, registry *Registry) (*Service, error) {
	addr, err := Address(address)
	if err != nil {
		return nil, err
	}
	if registry == nil || cert.PrivateKey == nil || len(cert.Certificate) == 0 {
		return nil, ErrRejected
	}
	pin, err := tlspin.FromDER(cert.Certificate[0])
	if err != nil {
		return nil, ErrRejected
	}
	return &Service{
		registry: registry,
		target:   Target{Address: addr, Pin: pin},
		tls:      &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol}},
	}, nil
}

// Each proof covers the operation, the exact relay endpoint and token, and
// this handshake's key material. Captured signatures cannot authorize a new
// connection. The home private key is never transmitted.
func proof(conn *tls.Conn, addr string, body []byte) ([]byte, error) {
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != protocol {
		return nil, ErrRejected
	}
	return state.ExportKeyingMaterial("EXPORTER-LazyWolf-RelayPair-v1", append([]byte(addr), body...), 32)
}

// One operation byte, 32 bytes of invitation material (zero for checks),
// uncompressed P-256 public key, and two 32-byte unsigned signature values.
const bodySize = 1 + 32 + len(HostKey{})

type frame [bodySize + 64]byte

func bound(ctx context.Context, conn net.Conn) func() {
	end := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(end) {
		end = d
	}
	if err := conn.SetDeadline(end); err != nil {
		conn.Close()
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	return func() { stop(); conn.Close() }
}

// ServeConn consumes and closes one accepted connection. A lost success
// response is resolved with Check, never by issuing another token implicitly.
func (s *Service) ServeConn(ctx context.Context, raw net.Conn) error {
	defer bound(ctx, raw)()
	conn := tls.Server(raw, s.tls)
	if conn.HandshakeContext(ctx) != nil || conn.ConnectionState().NegotiatedProtocol != protocol {
		return ErrRejected
	}
	var request frame
	defer clear(request[:])
	if _, err := io.ReadFull(conn, request[:]); err != nil {
		return ErrRejected
	}
	if request[0] == attach {
		if !s.verify(conn, &request) || ctx.Err() != nil {
			return ErrRejected
		}
		return s.attach(ctx, conn, HostKey(request[33:bodySize]), [32]byte(request[1:33]))
	}
	ok := ctx.Err() == nil && s.accept(conn, &request)
	var reply [1]byte
	if ok {
		reply[0] = 1
	}
	if _, err := conn.Write(reply[:]); err != nil {
		return ErrUnconfirmed
	}
	if !ok {
		return ErrRejected
	}
	return nil
}

func (s *Service) verify(conn *tls.Conn, request *frame) bool {
	key := HostKey(request[33:bodySize])
	msg, err := proof(conn, s.target.Address, request[:bodySize])
	if err != nil {
		return false
	}
	pub, err := key.parsed()
	if err != nil || !ecdsa.Verify(pub, msg, new(big.Int).SetBytes(request[bodySize:bodySize+32]), new(big.Int).SetBytes(request[bodySize+32:])) {
		return false
	}
	return true
}

func (s *Service) accept(conn *tls.Conn, request *frame) bool {
	if !s.verify(conn, request) {
		return false
	}
	key := HostKey(request[33:bodySize])
	token := [32]byte(request[1:33])
	switch request[0] {
	case enrol:
		return token != [32]byte{} && s.registry.Register(token, key) == nil
	case confirm:
		return token == [32]byte{} && s.registry.Authorized(key)
	case checkBinding:
		s.registry.mu.Lock()
		defer s.registry.mu.Unlock()
		g := s.registry.gateway
		return g != nil && g.service == s && token == g.binding
	}
	return false
}

// Pair expects a freshly generated identity saved in a pending slot. Never
// replace a live binding before the relay has acknowledged this one.
func (i Invitation) Pair(ctx context.Context, id *Identity) error {
	if i.token == [32]byte{} {
		return ErrRejected
	}
	return i.target.exchange(ctx, id, enrol, i.token)
}

// Check proves continued possession of an authorized identity after a
// restart or ambiguous reply. It cannot consume an invitation or add a host.
func (t Target) Check(ctx context.Context, id *Identity) error {
	return t.exchange(ctx, id, confirm, [32]byte{})
}

func (t Target) exchange(ctx context.Context, id *Identity, op byte, token [32]byte) error {
	conn, err := t.connect(ctx, id, op, token)
	if err == nil {
		conn.Close()
	}
	return err
}

func (t Target) connect(ctx context.Context, id *Identity, op byte, token [32]byte) (*tls.Conn, error) {
	key := id.Public()
	if !t.valid() || key == (HostKey{}) {
		return nil, ErrRejected
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	host, _, _ := net.SplitHostPort(t.Address)
	cfg := tlspin.TLSConfig(t.Pin)
	cfg.MinVersion, cfg.NextProtos, cfg.ServerName = tls.VersionTLS13, []string{protocol}, host
	dialer := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{KeepAliveConfig: returnKeepalive}}
	raw, err := dialer.DialContext(ctx, "tcp", t.Address)
	if err != nil {
		if errors.Is(err, tlspin.ErrMismatch) {
			return nil, ErrIdentity
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	keep := false
	defer func() {
		stop()
		if !keep {
			raw.Close()
		}
	}()
	end, _ := ctx.Deadline()
	if raw.SetDeadline(end) != nil {
		return nil, ErrUnavailable
	}
	conn := raw.(*tls.Conn)
	var request frame
	defer clear(request[:])
	request[0] = op
	copy(request[1:33], token[:])
	copy(request[33:bodySize], key[:])
	msg, err := proof(conn, t.Address, request[:bodySize])
	if err != nil {
		return nil, ErrIdentity
	}
	if copy(request[bodySize:], id.sign(msg)) != 64 {
		return nil, ErrRejected
	}
	if _, err := conn.Write(request[:]); err != nil {
		return nil, ErrUnconfirmed
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return nil, ErrUnconfirmed
	}
	if reply[0] != 1 {
		return nil, ErrRejected
	}
	if raw.SetDeadline(time.Time{}) != nil {
		return nil, ErrUnconfirmed
	}
	keep = true
	return conn, nil
}

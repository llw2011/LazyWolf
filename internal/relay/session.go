package relay

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"

	"lazywolf/internal/tlspin"
)

// DeviceSession authenticates each new TLS connection with HELLO/WELCOME.
// The client mutex protects the secret and the current connection's welcome.
type DeviceSession struct {
	client  *Client
	nodeID  NodeID
	secret  []byte
	welcome Welcome
	// Protected by client.mu. Only the first successful DATA on a replacement
	// connection may notify the tunnel, including after eager EnsureAuth.
	sentData, reconnected bool
}

// NewLazyDeviceSession creates a device stream without network I/O. The
// first SendDATA (or EnsureAuth) dials; a waiting reader never initiates it.
func NewLazyDeviceSession(addr string, pin tlspin.Pin, nodeID NodeID, secret []byte, dial DialFunc) *DeviceSession {
	c := NewClient(addr, pin)
	c.Dial = dial
	s := &DeviceSession{client: c, nodeID: nodeID, secret: append([]byte(nil), secret...)}
	c.device = s
	return s
}

// DialDevice is the eager form of NewLazyDeviceSession.
func DialDevice(ctx context.Context, addr string, pin tlspin.Pin, nodeID NodeID, secret []byte, dial DialFunc) (*DeviceSession, error) {
	s := NewLazyDeviceSession(addr, pin, nodeID, secret, dial)
	if err := s.EnsureAuth(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// helloLocked snapshots the credentials before leaving the client lock.
// Close may wipe the originals while the dial is being cancelled.
func (s *DeviceSession) helloLocked() ([]byte, error) {
	if len(s.secret) != SecretSize {
		return nil, ErrBadSecret
	}
	hello, err := EncodeHello(RoleDevice, s.nodeID, s.secret)
	if err != nil {
		return nil, err
	}
	defer clear(hello)
	return EncodeFrame(nil, FrameHello, 0, hello)
}

// Only the dialing writer can read the connection until this returns.
func exchangeHello(conn net.Conn, hello []byte) (Welcome, error) {
	if err := writeAll(conn, hello); err != nil {
		return Welcome{}, err
	}
	f, err := readOneFrame(conn)
	if err != nil {
		return Welcome{}, err
	}
	if f.Type == FrameErr {
		return Welcome{}, ErrBadAuth
	}
	if f.Type != FrameWelcome {
		return Welcome{}, fmt.Errorf("relay: expected WELCOME, got 0x%02x", f.Type)
	}
	w, err := ParseWelcome(f.Payload)
	if err != nil {
		return Welcome{}, err
	}
	if w.Version != Version {
		return Welcome{}, fmt.Errorf("relay: unsupported WELCOME version %d", w.Version)
	}
	return w, nil
}

// Welcome returns a snapshot for the current connection, or zero if offline.
func (s *DeviceSession) Welcome() Welcome {
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	w := s.welcome
	w.Token = append([]byte(nil), w.Token...)
	return w
}

func (s *DeviceSession) EnsureAuth(ctx context.Context) error {
	_, err := s.client.send(ctx, nil)
	return err
}

func (s *DeviceSession) SendDATA(wgPacket []byte) error {
	return s.client.SendDATA(wgPacket)
}

// SendDATAWithReconnect reports a replacement TLS connection only once.
// The optional predicate becomes false when that same connection retires.
func (s *DeviceSession) SendDATAWithReconnect(packet []byte) (func() bool, error) {
	return s.client.sendData(packet)
}

// ReadFrame implements DataStream. Non-DATA frames are skipped except
// ERR which fails the read.
func (s *DeviceSession) ReadFrame() (uint8, []byte, error) {
	for {
		typ, payload, err := s.client.ReadFrame()
		if err != nil {
			return 0, nil, err
		}
		switch typ {
		case FrameData:
			return typ, payload, nil
		case FrameErr:
			return 0, nil, ErrBadAuth
		}
	}
}

func (s *DeviceSession) Close() error    { return s.client.Close() }
func (s *DeviceSession) Interrupt()      { s.client.Interrupt() }
func (s *DeviceSession) ClearInterrupt() { s.client.ClearInterrupt() }

// ResetTransport retires only the current network connection; the reader
// stays attached and the next send performs a fresh TLS and device handshake.
func (s *DeviceSession) ResetTransport() { s.client.ResetTransport() }

// NewNodeID returns a random NodeID.
func NewNodeID() (NodeID, error) {
	var id NodeID
	_, err := rand.Read(id[:])
	return id, err
}

// NewSecret returns a random 32-byte HELLO secret.
func NewSecret() ([]byte, error) {
	b := make([]byte, SecretSize)
	_, err := rand.Read(b)
	return b, err
}

// DeclareLeg sends a LEG frame (udp or tls).
func (s *DeviceSession) DeclareLeg(leg uint8) error {
	frame, err := EncodeFrame(nil, FrameLeg, 0, EncodeLeg(leg))
	if err != nil {
		return err
	}
	_, err = s.client.send(context.Background(), frame)
	return err
}

var _ Stream = (*DeviceSession)(nil)

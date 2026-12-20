//go:build !android

package relay

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"lazywolf/internal/authguard"
)

// DefaultMaxDevices caps concurrent authenticated device sessions.
const DefaultMaxDevices = 64

// Idle timeouts use one-shot timers (no polling).
const (
	defaultUDPIdle  = 60 * time.Second
	defaultFwdIdle  = 120 * time.Second
	defaultHelloTO  = 10 * time.Second
	defaultReadIdle = 5 * time.Minute
)

// ServerConfig configures an LWRP relay. In embedded (形态 A) mode HubLeg
// is 127.0.0.1:<WG listen port> and the hub does not HELLO.
type ServerConfig struct {
	TLSConfig *tls.Config
	// TLSListen is host:port for the TLS listener. Empty disables TLS.
	TLSListen string
	// UDPListenA / UDPListenB are optional UDP sockets (host:port or
	// ":0"). Empty skips that socket. Tests bind 127.0.0.1:0.
	UDPListenA string
	UDPListenB string
	// HubLeg is where device WireGuard datagrams are forwarded
	// (embedded: 127.0.0.1:<WG port>).
	HubLeg netip.AddrPort
	// SecretHash is HashSecret(rawSecret). Compared in constant time.
	SecretHash [32]byte
	// MaxDevices defaults to DefaultMaxDevices.
	MaxDevices int
	// HubTLS, if set, is the hub's TLS stream (形态 B hub leg = TLS).
	// Embedded mode leaves it nil and uses HubLeg UDP only.
	HubTLS HubTLSLeg
	Logf   func(string, ...any)
}

// HubTLSLeg is the optional hub TLS data path used by TestSwitchHubTLSLeg.
// SendToHub delivers DATA{node_id}|wg; OnDeviceData registers the callback
// the hub uses to push packets back toward a device.
type HubTLSLeg interface {
	SendToHub(nodeID NodeID, wg []byte) error
	SetDeviceHandler(fn func(nodeID NodeID, wg []byte))
}

// Server is an in-process LWRP relay.
type Server struct {
	cfg    ServerConfig
	hellos *authguard.Guard

	mu      sync.Mutex
	closed  bool
	tlsLn   net.Listener
	udpA    *net.UDPConn
	udpB    *net.UDPConn
	addrA   netip.AddrPort
	addrB   netip.AddrPort
	pending map[net.Conn]struct{} // unverified streams to interrupt on shutdown
	byNode  map[NodeID]*session
	byFwd   map[netip.AddrPort]*session // local forward socket AddrPort → session
	byUDP   map[netip.AddrPort]*session // device UDP source → session
	devices atomic.Int32

	wg sync.WaitGroup
}

type session struct {
	node   NodeID
	token  []byte
	leg    uint8 // LegUDP or LegTLS; default LegTLS until LEG frame
	tls    net.Conn
	fwd    *net.UDPConn
	fwdAP  netip.AddrPort
	udpSrc netip.AddrPort
	lastC  uint64 // last accepted PING counter

	mu       sync.Mutex
	udpTimer *time.Timer
	fwdTimer *time.Timer
	closed   bool

	writeMu sync.Mutex // serialises TLS frame writes
}

// NewServer validates cfg and returns a stopped server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if !cfg.HubLeg.IsValid() && cfg.HubTLS == nil {
		return nil, errors.New("relay: HubLeg or HubTLS required")
	}
	if cfg.HubLeg.IsValid() && !cfg.HubLeg.Addr().Is4() {
		return nil, errors.New("relay: HubLeg must be IPv4")
	}
	if cfg.SecretHash == ([32]byte{}) {
		return nil, errors.New("relay: SecretHash required")
	}
	if cfg.TLSListen != "" && cfg.TLSConfig == nil {
		return nil, errors.New("relay: TLSConfig required when TLSListen is set")
	}
	if cfg.MaxDevices <= 0 {
		cfg.MaxDevices = DefaultMaxDevices
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.TLSConfig != nil {
		c := cfg.TLSConfig.Clone()
		c.MinVersion = tls.VersionTLS13
		if len(c.NextProtos) == 0 {
			c.NextProtos = []string{ALPN}
		}
		cfg.TLSConfig = c
	}
	return &Server{
		cfg: cfg,
		hellos: authguard.New(authguard.Config{
			MaxPending: 32, MaxPerPeer: 8, Failures: 12,
			Window: time.Minute, Cooldown: 15 * time.Second,
		}),
		pending: make(map[net.Conn]struct{}),
		byNode:  map[NodeID]*session{},
		byFwd:   map[netip.AddrPort]*session{},
		byUDP:   map[netip.AddrPort]*session{},
	}, nil
}

// Start opens listeners and accepts connections. It is safe to Close
// without Start; Start may be called at most once.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("relay: server closed")
	}
	if s.cfg.HubTLS != nil {
		s.cfg.HubTLS.SetDeviceHandler(s.fromHubTLS)
	}
	if s.cfg.UDPListenA != "" {
		c, err := listenUDP(s.cfg.UDPListenA)
		if err != nil {
			return fmt.Errorf("relay: UDP A: %w", err)
		}
		s.udpA = c
		s.addrA = c.LocalAddr().(*net.UDPAddr).AddrPort()
		s.wg.Add(1)
		go s.readUDP(c, true)
	}
	if s.cfg.UDPListenB != "" {
		c, err := listenUDP(s.cfg.UDPListenB)
		if err != nil {
			s.closeLocked()
			return fmt.Errorf("relay: UDP B: %w", err)
		}
		s.udpB = c
		s.addrB = c.LocalAddr().(*net.UDPAddr).AddrPort()
		s.wg.Add(1)
		go s.readUDP(c, false)
	}
	// If UDP was not configured, synthesize loopback placeholders so
	// WELCOME still encodes valid candidates (unused until M3 punch).
	if !s.addrA.IsValid() {
		s.addrA = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)
	}
	if !s.addrB.IsValid() {
		s.addrB = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)
	}
	if s.cfg.TLSListen != "" {
		ln, err := tls.Listen("tcp", s.cfg.TLSListen, s.cfg.TLSConfig)
		if err != nil {
			s.closeLocked()
			return fmt.Errorf("relay: TLS listen: %w", err)
		}
		// Force IPv4 loopback when asked: tls.Listen("tcp","127.0.0.1:0") is fine.
		s.tlsLn = ln
		s.wg.Add(1)
		go s.acceptTLS()
	}
	return nil
}

func listenUDP(addr string) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp4", ua)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// TLSAddr returns the bound TLS listen address, or nil.
func (s *Server) TLSAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tlsLn == nil {
		return nil
	}
	return s.tlsLn.Addr()
}

// UDPA / UDPB return the bound UDP candidates (may be port 0 placeholders).
func (s *Server) UDPA() netip.AddrPort { s.mu.Lock(); defer s.mu.Unlock(); return s.addrA }
func (s *Server) UDPB() netip.AddrPort { s.mu.Lock(); defer s.mu.Unlock(); return s.addrB }

// DeviceCount is the number of authenticated device sessions.
func (s *Server) DeviceCount() int { return int(s.devices.Load()) }

// AuthenticationStats reports aggregate handshake activity for this process.
func (s *Server) AuthenticationStats() authguard.Stats { return s.hellos.Snapshot() }

// Close stops listeners and tears down sessions.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closeLocked()
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

func (s *Server) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	if s.tlsLn != nil {
		_ = s.tlsLn.Close()
	}
	if s.udpA != nil {
		_ = s.udpA.Close()
	}
	if s.udpB != nil {
		_ = s.udpB.Close()
	}
	for c := range s.pending {
		_ = c.SetDeadline(time.Now())
	}
	for _, sess := range s.byNode {
		sess.close()
	}
	s.byNode = map[NodeID]*session{}
	s.byFwd = map[netip.AddrPort]*session{}
	s.byUDP = map[netip.AddrPort]*session{}
}

func (s *Server) acceptTLS() {
	defer s.wg.Done()
	for {
		c, err := s.tlsLn.Accept()
		if err != nil {
			return
		}
		// Reserve capacity before allocating a worker or starting TLS.
		if ticket := s.beginHello(c, false); ticket != nil {
			go s.serveTLS(c, ticket)
		} else {
			_ = c.Close()
		}
	}
}

// ServeDeviceTLS accepts a stream already handshaken by the home's shared
// HTTPS/LWRP entry. The ordinary device HELLO check still runs. It owns the
// connection until the device disconnects, without opening another listener.
func (s *Server) ServeDeviceTLS(c *tls.Conn) {
	state := c.ConnectionState()
	if !state.HandshakeComplete || state.Version < tls.VersionTLS13 || state.NegotiatedProtocol != ALPN {
		_ = c.Close()
		return
	}
	// The reverse stream identifies the gateway, not the individual device.
	ticket := s.beginHello(c, true)
	if ticket == nil {
		_ = c.NetConn().Close()
		return
	}
	s.serveTLS(c, ticket)
}

func (s *Server) beginHello(c net.Conn, shared bool) *authguard.Ticket {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || c.SetDeadline(time.Now().Add(defaultHelloTO)) != nil {
		return nil
	}
	ticket, _ := s.hellos.Begin(c.RemoteAddr().String(), shared)
	if ticket != nil {
		s.pending[c] = struct{}{}
		s.wg.Add(1)
	}
	return ticket
}

func (s *Server) authenticateHello(raw net.Conn) (NodeID, error) {
	// Reading the first TLS record completes the handshake on direct streams.
	f, err := readOneFrame(raw)
	if err != nil {
		return NodeID{}, err
	}
	defer clear(f.Payload)
	h, err := ParseHello(f.Payload)
	if f.Type != FrameHello || err != nil || h.Version != Version || h.Role != RoleDevice {
		return NodeID{}, ErrBadType
	}
	got := HashSecret(h.Secret)
	if subtle.ConstantTimeCompare(got[:], s.cfg.SecretHash[:]) != 1 {
		return NodeID{}, ErrBadAuth
	}
	return h.NodeID, nil
}

func (s *Server) serveTLS(raw net.Conn, ticket *authguard.Ticket) {
	defer s.wg.Done()
	defer raw.Close()

	node, err := s.authenticateHello(raw)
	outcome := authguard.Success
	if err != nil {
		outcome = authguard.Invalid
		var op *net.OpError
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || (errors.As(err, &op) && !op.Timeout()) {
			// A transport disconnect alone is not a rejected credential.
			outcome = authguard.Abandon
		}
	}
	s.mu.Lock()
	delete(s.pending, raw)
	if s.closed {
		outcome = authguard.Abandon
	}
	ticket.Finish(outcome)
	s.mu.Unlock()
	if outcome != authguard.Success {
		switch err {
		case ErrBadType:
			s.writeErr(raw, 1)
		case ErrBadAuth:
			s.writeErr(raw, 2)
		}
		return
	}

	sess, err := s.register(node, raw)
	if err != nil {
		s.writeErr(raw, 3)
		return
	}
	defer s.unregister(sess)
	_ = raw.SetDeadline(time.Time{})

	token := make([]byte, TokenSize)
	if _, err := rand.Read(token); err != nil {
		return
	}
	sess.token = token
	wel, err := EncodeWelcome(s.UDPA(), s.UDPB(), token)
	if err != nil {
		return
	}
	frame, err := EncodeFrame(nil, FrameWelcome, 0, wel)
	if err != nil {
		return
	}
	if err := sess.writeTLS(frame); err != nil {
		return
	}

	s.wg.Add(1)
	go s.readFwd(sess)

	for {
		_ = raw.SetReadDeadline(time.Now().Add(defaultReadIdle))
		f, err := readOneFrame(raw)
		if err != nil {
			return
		}
		switch f.Type {
		case FrameData:
			s.fromDeviceTLS(sess, f.Payload)
		case FrameLeg:
			leg, err := ParseLeg(f.Payload)
			if err != nil {
				continue
			}
			sess.mu.Lock()
			sess.leg = leg
			sess.mu.Unlock()
		case FrameAddr, FramePing:
			if f.Type == FramePing {
				pong, _ := EncodeFrame(nil, FramePong, 0, nil)
				_ = sess.writeTLS(pong)
			}
			// ADDR handled in M3.
		case FramePong:
			// ignore
		default:
			// skip unknown control
		}
	}
}

func (s *Server) writeErr(c net.Conn, code uint8) {
	frame, err := EncodeFrame(nil, FrameErr, 0, []byte{code})
	if err != nil {
		return
	}
	_, _ = c.Write(frame)
}

func (s *Server) register(id NodeID, c net.Conn) (*session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if int(s.devices.Load()) >= s.cfg.MaxDevices {
		return nil, ErrTooMany
	}
	if old, ok := s.byNode[id]; ok {
		old.close()
		delete(s.byNode, id)
		delete(s.byFwd, old.fwdAP)
		if old.udpSrc.IsValid() {
			delete(s.byUDP, old.udpSrc)
		}
		s.devices.Add(-1)
	}
	fwd, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		return nil, err
	}
	fwdAP := fwd.LocalAddr().(*net.UDPAddr).AddrPort()
	sess := &session{
		node:  id,
		leg:   LegTLS,
		tls:   c,
		fwd:   fwd,
		fwdAP: fwdAP,
	}
	s.byNode[id] = sess
	s.byFwd[fwdAP] = sess
	s.devices.Add(1)
	sess.armFwdIdle(s, defaultFwdIdle)
	return sess, nil
}

func (s *Server) unregister(sess *session) {
	sess.close()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.byNode[sess.node]
	if !ok || cur != sess {
		return
	}
	delete(s.byNode, sess.node)
	delete(s.byFwd, sess.fwdAP)
	if sess.udpSrc.IsValid() {
		delete(s.byUDP, sess.udpSrc)
	}
	s.devices.Add(-1)
}

func (s *Server) fromDeviceTLS(sess *session, wg []byte) {
	if len(wg) == 0 {
		return
	}
	sess.touchFwd(s)
	if s.cfg.HubTLS != nil {
		_ = s.cfg.HubTLS.SendToHub(sess.node, wg)
		return
	}
	_, _ = sess.fwd.WriteToUDPAddrPort(wg, s.cfg.HubLeg)
}

func (s *Server) fromHubTLS(nodeID NodeID, wg []byte) {
	s.mu.Lock()
	sess := s.byNode[nodeID]
	s.mu.Unlock()
	if sess == nil {
		return
	}
	s.toDevice(sess, wg)
}

func (s *Server) readFwd(sess *session) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := sess.fwd.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		// Only accept packets that claim to be from the hub leg, or any
		// when HubTLS is used (shouldn't happen). Embedded hub is loopback.
		if s.cfg.HubLeg.IsValid() && from != s.cfg.HubLeg {
			// Still forward: WG may source from the same port with different
			// observed address forms; require same port on loopback.
			if !from.Addr().IsLoopback() || from.Port() != s.cfg.HubLeg.Port() {
				continue
			}
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		sess.touchFwd(s)
		s.toDevice(sess, pkt)
	}
}

func (s *Server) toDevice(sess *session, wg []byte) {
	sess.mu.Lock()
	leg := sess.leg
	src := sess.udpSrc
	sess.mu.Unlock()
	if leg == LegUDP && src.IsValid() && s.udpA != nil {
		_, _ = s.udpA.WriteToUDPAddrPort(wg, src)
		return
	}
	frame, err := EncodeFrame(nil, FrameData, 0, wg)
	if err != nil {
		return
	}
	_ = sess.writeTLS(frame)
}

func (sess *session) writeTLS(frame []byte) error {
	sess.writeMu.Lock()
	defer sess.writeMu.Unlock()
	sess.mu.Lock()
	c := sess.tls
	closed := sess.closed
	sess.mu.Unlock()
	if closed || c == nil {
		return net.ErrClosed
	}
	return writeAll(c, frame)
}

func (sess *session) close() {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.closed = true
	if sess.udpTimer != nil {
		sess.udpTimer.Stop()
	}
	if sess.fwdTimer != nil {
		sess.fwdTimer.Stop()
	}
	c := sess.tls
	sess.tls = nil
	sess.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	// A reconnect can retire this session while its receive loop or
	// final writer still uses fwd. Closing the immutable socket unblocks
	// both; clearing its pointer here would race the in-flight calls.
	if sess.fwd != nil {
		_ = sess.fwd.Close()
	}
}

func (sess *session) armFwdIdle(s *Server, d time.Duration) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed {
		return
	}
	if sess.fwdTimer != nil {
		sess.fwdTimer.Stop()
	}
	sess.fwdTimer = time.AfterFunc(d, func() {
		s.cfg.Logf("relay: forward idle for node %x", sess.node[:4])
		s.unregister(sess)
	})
}

func (sess *session) touchFwd(s *Server) {
	sess.armFwdIdle(s, defaultFwdIdle)
}

func (sess *session) armUDPIdle(s *Server, d time.Duration) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.udpTimer != nil {
		sess.udpTimer.Stop()
	}
	sess.udpTimer = time.AfterFunc(d, func() {
		s.mu.Lock()
		if cur := s.byUDP[sess.udpSrc]; cur == sess {
			delete(s.byUDP, sess.udpSrc)
		}
		s.mu.Unlock()
		sess.mu.Lock()
		sess.udpSrc = netip.AddrPort{}
		sess.mu.Unlock()
	})
}

func (s *Server) readUDP(c *net.UDPConn, isA bool) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		msg := buf[:n]
		if len(msg) >= 4 && string(msg[:4]) == Magic {
			u, err := ParseUDP(msg)
			if err != nil {
				continue
			}
			switch u.Type {
			case UDPPing:
				s.handlePING(from, u.Payload)
			case UDPPunch:
				// discard
			}
			continue
		}
		// Bare WireGuard datagram on port A only.
		if !isA {
			continue
		}
		s.mu.Lock()
		sess := s.byUDP[from]
		s.mu.Unlock()
		if sess == nil {
			continue
		}
		sess.armUDPIdle(s, defaultUDPIdle)
		s.fromDeviceTLS(sess, append([]byte(nil), msg...))
	}
}

func (s *Server) handlePING(from netip.AddrPort, payload []byte) {
	// Find session by trying tokens? We need token to verify. Index by
	// scanning authenticated sessions — max 64, fine. Or require prior TLS.
	s.mu.Lock()
	sessions := make([]*session, 0, len(s.byNode))
	for _, sess := range s.byNode {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		if len(sess.token) != TokenSize {
			continue
		}
		nonce, _, err := VerifyPING(payload, sess.token, &sess.lastC)
		if err != nil {
			continue
		}
		s.mu.Lock()
		if old := sess.udpSrc; old.IsValid() && old != from {
			delete(s.byUDP, old)
		}
		sess.udpSrc = from
		s.byUDP[from] = sess
		s.mu.Unlock()
		sess.armUDPIdle(s, defaultUDPIdle)
		pong, err := EncodePONG(nonce, from)
		if err != nil {
			return
		}
		msg := EncodeUDP(nil, UDPPong, pong)
		if s.udpA != nil {
			_, _ = s.udpA.WriteToUDPAddrPort(msg, from)
		}
		return
	}
}

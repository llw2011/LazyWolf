package relay

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"lazywolf/internal/tlspin"
)

// Stream is a lazy TLS 1.3 LWRP client connection. PathBind writes WireGuard
// datagrams with SendDATA and reads inbound frames with ReadFrame; higher
// layers own HELLO/WELCOME and path choice.
type Stream interface {
	SendDATA(wgPacket []byte) error
	ReadFrame() (frameType uint8, payload []byte, err error)
	Close() error
}

// DialFunc opens a raw TCP connection. On Android it should wrap
// protectControl so the socket never enters the VPN.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// NewClient returns a TLS stream client for addr, pinned to pin.
func NewClient(addr string, pin tlspin.Pin) *Client {
	c := &Client{Addr: addr, Pin: pin}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *Client) initLocked() {
	if c.cond == nil {
		c.cond = sync.NewCond(&c.mu)
	}
}

// Client is a TLS 1.3 LWRP stream client with SPKI pin checks and lazy
// connect. Reconnect uses a one-shot backoff capped at 30s; there is no
// polling and no timer that decides whether a peer is online.
type Client struct {
	// Addr is host:port of the relay TLS listener.
	Addr string
	// Pin is the relay certificate SPKI pin; required.
	Pin tlspin.Pin
	// Dial, if set, replaces the default TCP dialer (Android protect).
	Dial DialFunc
	// HandshakeTimeout bounds TLS and any HELLO exchange; 0 uses tlspin.DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration

	mu   sync.Mutex
	cond *sync.Cond // created with the Client; wakes readers
	conn *tls.Conn
	// interrupted is set by Interrupt and cleared by ClearInterrupt. While
	// set, ReadFrame returns ErrInterrupted.
	interrupted bool
	closed      bool
	backoff     time.Duration
	nextDial    time.Time // zero = may dial now; after a failure, wait until this

	device *DeviceSession // optional; requires HELLO before publishing conn
	writer *transportWriter
}

// One writer per network generation. A late or uncooperative dial cannot
// block a new generation, publish into it, or change its reconnect backoff.
type transportWriter struct {
	mu     sync.Mutex
	cancel context.CancelFunc // current connect attempt, protected by Client.mu
}

const maxBackoff = 30 * time.Second

var (
	ErrClosed     = errors.New("relay: stream closed")
	ErrBackoff    = errors.New("relay: reconnect backoff not elapsed")
	ErrNoDialAddr = errors.New("relay: empty Addr")
	// ErrInterrupted is returned by ReadFrame after Interrupt. The client
	// stays usable: a later SendDATA may connect again.
	ErrInterrupted = errors.New("relay: stream read interrupted")
)

func (c *Client) broadcastLocked() {
	c.initLocked()
	c.cond.Broadcast()
}

// SendDATA writes one FrameData carrying a WireGuard datagram. The TLS
// connection is opened on the first call (lazy connect). A write error
// closes the connection and arms a one-shot reconnect backoff (capped at
// 30s); the next successful wait then dials again.
func (c *Client) SendDATA(wgPacket []byte) error {
	_, err := c.sendData(wgPacket)
	return err
}

func (c *Client) sendData(wgPacket []byte) (func() bool, error) {
	frame, err := EncodeFrame(nil, FrameData, 0, wgPacket)
	if err != nil {
		return nil, err
	}
	return c.send(context.Background(), frame)
}

// A nil frame only ensures a ready connection. Never replay a failed frame.
func (c *Client) send(ctx context.Context, frame []byte) (func() bool, error) {
	c.mu.Lock()
	if c.writer == nil {
		c.writer = &transportWriter{}
	}
	writer := c.writer
	c.mu.Unlock()

	writer.mu.Lock()
	defer writer.mu.Unlock()
	conn, err := c.connection(ctx, writer)
	if err != nil || frame == nil {
		return nil, err
	}
	err = writeAll(conn, frame)
	var replacement func() bool
	c.mu.Lock()
	current := c.conn == conn
	if current {
		if err != nil {
			c.detachLocked()
			c.armBackoffLocked(time.Now())
		} else {
			c.backoff = 0
			if d := c.device; d != nil && len(frame) > 0 && frame[0] == FrameData {
				if d.reconnected {
					replacement = func() bool {
						c.mu.Lock()
						defer c.mu.Unlock()
						return c.conn == conn
					}
				}
				d.sentData, d.reconnected = true, false
			}
		}
	}
	c.mu.Unlock()
	if current && err != nil {
		_ = conn.NetConn().Close()
	}
	return replacement, err
}

// ReadFrame never dials. Wait for an authenticated connection and ignore
// late completions from any socket that was superseded while reading.
func (c *Client) ReadFrame() (frameType uint8, payload []byte, err error) {
	for {
		c.mu.Lock()
		c.initLocked()
		for c.conn == nil && !c.closed && !c.interrupted {
			c.cond.Wait()
		}
		if c.closed {
			c.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		if c.interrupted {
			c.mu.Unlock()
			return 0, nil, ErrInterrupted
		}
		conn := c.conn
		c.mu.Unlock()

		f, err := readOneFrame(conn)
		c.mu.Lock()
		if c.conn != conn {
			c.mu.Unlock()
			continue
		}
		if err == nil {
			c.mu.Unlock()
			return f.Type, f.Payload, nil
		}
		c.detachLocked()
		c.armBackoffLocked(time.Now())
		c.mu.Unlock()
		_ = conn.NetConn().Close()
	}
}

// Interrupt wakes a blocked reader and prevents sends until ClearInterrupt.
// PathBind uses it to drain the previous bind's receive functions.
func (c *Client) Interrupt() {
	c.mu.Lock()
	c.interrupted = true
	c.resetLocked()
	c.mu.Unlock()
}

func (c *Client) ClearInterrupt() {
	c.mu.Lock()
	c.interrupted = false
	c.mu.Unlock()
}

// ResetTransport cancels a dial, handshake or active connection on a network
// change. It does not interrupt the reader or clear a bind-level Interrupt.
func (c *Client) ResetTransport() {
	c.mu.Lock()
	c.resetLocked()
	c.mu.Unlock()
}

// Close tears down the TLS connection. Further SendDATA calls fail.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.device != nil {
		clear(c.device.secret)
	}
	return c.resetLocked()
}

func (c *Client) resetLocked() error {
	if c.writer != nil && c.writer.cancel != nil {
		c.writer.cancel()
	}
	c.writer = nil
	c.backoff = 0
	c.nextDial = time.Time{}
	c.broadcastLocked()
	if conn := c.detachLocked(); conn != nil {
		// Don't wait for a TLS close_notify on a network that is gone.
		return conn.NetConn().Close()
	}
	return nil
}

func (c *Client) detachLocked() *tls.Conn {
	conn := c.conn
	c.conn = nil
	if c.device != nil {
		clear(c.device.welcome.Token)
		c.device.welcome = Welcome{}
	}
	return conn
}

// ResetBackoff clears a pending reconnect wait so the next SendDATA may
// dial immediately (e.g. after a network-change event). It does not dial.
func (c *Client) ResetBackoff() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.backoff = 0
	c.nextDial = time.Time{}
}

// connection runs under writer.mu. Client.mu is never held across dialing,
// TLS negotiation, or the device protocol exchange.
func (c *Client) connection(ctx context.Context, writer *transportWriter) (*tls.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if c.interrupted || writer != c.writer {
		c.mu.Unlock()
		return nil, ErrInterrupted
	}
	if c.conn != nil {
		conn := c.conn
		c.mu.Unlock()
		return conn, nil
	}
	if c.Addr == "" {
		c.mu.Unlock()
		return nil, ErrNoDialAddr
	}
	if c.Pin.IsZero() {
		c.mu.Unlock()
		return nil, tlspin.ErrNoPin
	}
	if time.Now().Before(c.nextDial) {
		c.mu.Unlock()
		return nil, ErrBackoff
	}
	var hello []byte
	if c.device != nil {
		var err error
		hello, err = c.device.helloLocked()
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		defer clear(hello)
	}
	ctx, cancel := context.WithCancel(ctx)
	writer.cancel = cancel
	c.mu.Unlock()

	conn, welcome, err := c.connect(ctx, hello)
	cancel()
	c.mu.Lock()
	writer.cancel = nil
	if writer != c.writer {
		c.mu.Unlock()
		if conn != nil {
			_ = conn.NetConn().Close()
		}
		clear(welcome.Token)
		return nil, ErrInterrupted
	}
	defer c.mu.Unlock()
	if err != nil {
		c.armBackoffLocked(time.Now())
		return nil, err
	}
	if c.device != nil {
		c.device.welcome = welcome
		c.device.reconnected = c.device.sentData
	}
	c.conn = conn
	c.nextDial = time.Time{}
	c.broadcastLocked()
	return conn, nil
}

func (c *Client) connect(ctx context.Context, hello []byte) (*tls.Conn, Welcome, error) {
	dialCtx, stopDial := context.WithTimeout(ctx, tlspin.DialTimeout)
	raw, err := c.dialRaw(dialCtx)
	stopDial()
	if err != nil {
		return nil, Welcome{}, err
	}
	hs := c.HandshakeTimeout
	if hs <= 0 {
		hs = tlspin.DefaultHandshakeTimeout
	}
	cfg := tlspin.TLSConfig(c.Pin)
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{ALPN}
	if host, _, err := net.SplitHostPort(c.Addr); err == nil {
		cfg.ServerName = host
	}
	tc := tls.Client(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, hs)
	defer cancel()
	// The post-TLS HELLO write and WELCOME read don't take a context.
	// Stop this hook before publication; it owns only this attempt's fd.
	stop := context.AfterFunc(hctx, func() { _ = raw.Close() })
	err = tc.HandshakeContext(hctx)
	if err == nil {
		err = tlspin.VerifyConnection(c.Pin)(tc.ConnectionState())
	}
	var welcome Welcome
	if err == nil && hello != nil {
		welcome, err = exchangeHello(tc, hello)
	}
	if !stop() || hctx.Err() != nil {
		err = hctx.Err()
	}
	if err != nil {
		_ = raw.Close()
		clear(welcome.Token)
		return nil, Welcome{}, err
	}
	return tc, welcome, nil
}

func (c *Client) dialRaw(ctx context.Context) (net.Conn, error) {
	if c.Dial != nil {
		return c.Dial(ctx, "tcp", c.Addr)
	}
	d := &net.Dialer{Timeout: tlspin.DialTimeout}
	return d.DialContext(ctx, "tcp", c.Addr)
}

func (c *Client) armBackoffLocked(now time.Time) {
	if c.backoff <= 0 {
		c.backoff = time.Second
	} else {
		c.backoff *= 2
		if c.backoff > maxBackoff {
			c.backoff = maxBackoff
		}
	}
	c.nextDial = now.Add(c.backoff)
}

// readOneFrame reads one TLS-stream frame: an 8-byte header then payload.
func readOneFrame(r io.Reader) (Frame, error) {
	var hdr [headerFrameSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(hdr[4:8])
	if n > MaxFramePayload {
		return Frame{}, ErrPayloadTooBig
	}
	payload := make([]byte, int(n))
	if _, err := io.ReadFull(r, payload); err != nil {
		return Frame{}, err
	}
	return Frame{Type: hdr[0], Flags: hdr[1], Payload: payload}, nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

var _ Stream = (*Client)(nil)

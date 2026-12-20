package tlspin

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Pinned HTTP: the one HTTP/HTTPS client setup for talking to a console
// whose TLS key is pinned, shared by 'client claim' (internal/client) and
// the console admin CLI (cmd/lazywolf console).
//
// Every connection is made by dial, which needs a non-zero pin and checks
// it three times: VerifyPeerCertificate (rejects a wrong key during a full
// handshake, before any request byte is sent), VerifyConnection (also runs
// on resumed sessions) and an explicit check of the finished handshake. No
// session cache is set, so there is no resumption anyway. The transport
// has no proxy (the console is on the LAN; a system or environment proxy
// would see the request and could not be pinned through), refuses plain
// connections, speaks HTTP/1.1 only, does not ask for compression, and
// the client does not follow redirects (the 3xx reply is returned).

// ErrNoPin is returned for a zero pin, or by the dial for a configuration
// whose pin checks are missing.
var ErrNoPin = errors.New("tlspin: no pin")

// ErrPlain is returned when something tries a plain (non-TLS) connection
// through a pinned transport.
var ErrPlain = errors.New("tlspin: plain connections are not allowed to a pinned console")

// DialTimeout bounds the TCP connect of a pinned dial.
const DialTimeout = 10 * time.Second

// DefaultHandshakeTimeout bounds the TLS handshake of a pinned dial when
// HTTPOptions leaves HandshakeTimeout at 0. The transport's own
// TLSHandshakeTimeout does not apply: DialTLSContext bypasses it.
const DefaultHandshakeTimeout = 10 * time.Second

// DefaultMaxHeaderBytes caps response headers when HTTPOptions leaves
// MaxHeaderBytes at 0.
const DefaultMaxHeaderBytes = 64 << 10

// HTTPOptions holds what differs between the callers; everything else is
// fixed (see above).
type HTTPOptions struct {
	// DialContext lets the VPN owner select a physical network for DNS
	// and TCP. The original server name and all TLS checks stay here.
	DialContext func(context.Context, string, string) (net.Conn, error)
	// Timeout bounds the whole request (http.Client.Timeout) and the wait
	// for response headers. 0: no limit; the caller's context decides.
	Timeout time.Duration
	// KeepAlive lets the transport reuse a connection for several
	// requests (the console CLI: login, calls, logout). Each new
	// connection is dialed and pinned the same way. Off: one connection
	// per request (claim: a single exchange).
	KeepAlive bool
	// MaxHeaderBytes caps response headers; 0: DefaultMaxHeaderBytes.
	MaxHeaderBytes int64
	// HandshakeTimeout bounds each TLS handshake, whatever Timeout and the
	// caller's context say (a server that accepts and never answers must
	// not hang a client without a timeout). 0: DefaultHandshakeTimeout;
	// there is no "unlimited".
	HandshakeTimeout time.Duration
}

func (o HTTPOptions) handshakeTimeout() time.Duration {
	if o.HandshakeTimeout <= 0 {
		return DefaultHandshakeTimeout
	}
	return o.HandshakeTimeout
}

// TLSConfig is the only TLS configuration of a pinned connection: no chain
// or name check (the console certificate is self-signed; the pin replaces
// them), the pin checked on every handshake, no session cache, TLS 1.2+
// like the console.
func TLSConfig(pin Pin) *tls.Config {
	return &tls.Config{
		MinVersion:            tls.VersionTLS12,
		InsecureSkipVerify:    true, // replaced by the pin checks below
		VerifyPeerCertificate: Verify(pin),
		VerifyConnection:      VerifyConnection(pin),
		// ClientSessionCache stays nil: no resumption (see the package comment).
	}
}

// HTTPTransport returns a transport whose every connection goes through a
// pinned TLS dial (see the comment at the top of this file).
func HTTPTransport(pin Pin, opt HTTPOptions) (*http.Transport, error) {
	if pin.IsZero() {
		return nil, ErrNoPin
	}
	cfg := TLSConfig(pin)
	connect := opt.DialContext
	if connect == nil {
		connect = (&net.Dialer{Timeout: DialTimeout}).DialContext
	}
	hs := opt.handshakeTimeout()
	maxHdr := opt.MaxHeaderBytes
	if maxHdr <= 0 {
		maxHdr = DefaultMaxHeaderBytes
	}
	return &http.Transport{
		Proxy: nil, // LAN console: never through a proxy
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, ErrPlain
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(ctx, connect, cfg, pin, hs, network, addr)
		},
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/1.1 only
		DisableKeepAlives:      !opt.KeepAlive,
		DisableCompression:     true,
		ResponseHeaderTimeout:  opt.Timeout,
		MaxResponseHeaderBytes: maxHdr,
	}, nil
}

// HTTPClient returns a client on HTTPTransport that does not follow
// redirects: a 3xx reply is returned to the caller as is.
func HTTPClient(pin Pin, opt HTTPOptions) (*http.Client, error) {
	tr, err := HTTPTransport(pin, opt)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: tr,
		Timeout:   opt.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// handshakeTimeoutError is a net.Error with Timeout() true (so
// url.Error.Timeout reports it too) wrapping context.DeadlineExceeded.
type handshakeTimeoutError struct {
	addr  string
	after time.Duration
}

func (e *handshakeTimeoutError) Error() string {
	return fmt.Sprintf("tlspin: TLS handshake with %s timed out after %v", e.addr, e.after)
}
func (e *handshakeTimeoutError) Timeout() bool   { return true }
func (e *handshakeTimeoutError) Temporary() bool { return false }
func (e *handshakeTimeoutError) Unwrap() error   { return context.DeadlineExceeded }

// dial makes one TLS connection and checks the pin on the finished
// handshake once more before handing it to the HTTP client. It refuses a
// configuration without the pin checks or with a session cache. The
// handshake gets its own deadline hs (a derived context, so nothing is
// left on the connection afterwards); the caller's ctx still applies.
func dial(ctx context.Context, connect func(context.Context, string, string) (net.Conn, error), base *tls.Config, pin Pin, hs time.Duration, network, addr string) (net.Conn, error) {
	if pin.IsZero() || base.VerifyConnection == nil || base.VerifyPeerCertificate == nil || base.ClientSessionCache != nil {
		return nil, ErrNoPin
	}
	raw, err := connect(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := base.Clone()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		cfg.ServerName = host // SNI for a host name; ignored for an IP
	}
	tc := tls.Client(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, hs)
	err = tc.HandshakeContext(hctx)
	timedOut := errors.Is(hctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
	cancel()
	if err != nil {
		_ = raw.Close()
		if timedOut {
			// Own bound hit, not the caller's: say so.
			return nil, &handshakeTimeoutError{addr: addr, after: hs}
		}
		return nil, err
	}
	if err := VerifyConnection(pin)(tc.ConnectionState()); err != nil {
		_ = tc.Close()
		return nil, err
	}
	return tc, nil
}

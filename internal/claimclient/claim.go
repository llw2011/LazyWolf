// Package claimclient is the device side of the one-time claim protocol
// (client-design sections 2, 4 and 6; server side: internal/console),
// without any storage: link and pin parsing, the pinned HTTP client, the
// client-key exchange (claimkey.go), the older server-key .conf fetch and
// the endpoint order. It is plain Go with no platform code (it builds for
// android/arm64): the Windows client (internal/client, which seals the
// result with DPAPI) and the Android binding (mobile/lwmobile, whose
// caller keeps the keys in the Android Keystore) share it.
//
// Both modes are a POST of an urlencoded form with confirm=1 to the
// one-time link, without Origin and Sec-Fetch-Site, which the server
// accepts.
//
// The console certificate is self-signed; the pin replaces chain and name
// checks. Every connection is made by the shared pinned client
// (internal/tlspin), which needs a non-zero pin and checks it three
// times: VerifyPeerCertificate (rejects a wrong key during a full
// handshake, before any request byte is sent), VerifyConnection (also
// runs on resumed sessions) and an explicit check of the finished
// handshake. No session cache is set, so there is no resumption anyway.
// Plain http:// and redirects are refused, and no proxy is used: the
// console is on the LAN, and a system or environment proxy would see the
// token (and could not be pinned through anyway).
//
// The token is the capability: it never appears in an error or a log
// line (errors show the link as https://host:port/claim/...).
//
// Whether a failed claim burned the link is told apart with httptrace:
// a failure before the TLS connection was handed to the request (dial,
// handshake, pin) sent nothing, so the link is still unused; once the
// connection was in use, the request may have reached the console, even
// if the client later reports a write failure, so the link may be used up. Any
// failure after an HTTP 200 means the server has delivered (and used up)
// the link.
package claimclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/endpoint"
	"lazywolf/internal/tlspin"
)

// ErrClaim wraps every claim failure.
var ErrClaim = errors.New("client: claim")

// pinMismatchHint follows every pin mismatch. The received value is shown
// so a mistyped pin can be compared, but must not be trusted.
const pinMismatchHint = "Do not copy the received value: take the pin from the console page, 'lazywolf tls pin' or doctor on the server. A mismatch can mean you are not talking to your own console."

// ErrNoPin reports a missing, zero or unreadable -tls-spki-sha256.
var ErrNoPin = errors.New("client: claim needs -tls-spki-sha256 <64 hex digits>, the console TLS pin shown with the claim link, by 'lazywolf tls pin' or by doctor on the server")

const (
	claimPathPrefix = "/claim/"
	// TokenLen is the token length: 32 bytes, base64url without padding
	// (as the server issues).
	TokenLen = 43
	// DefaultTimeout bounds the whole claim exchange.
	DefaultTimeout = 30 * time.Second
	// MaxHeader caps the reply header.
	MaxHeader = 16 << 10
	// MaxReplySize bounds a reply body (a .conf or the JSON reply).
	MaxReplySize = 64 << 10
)

// ParsePin reads the -tls-spki-sha256 value. Empty, malformed and
// all-zero pins are refused.
func ParsePin(s string) (tlspin.Pin, error) {
	if strings.TrimSpace(s) == "" {
		return tlspin.Pin{}, ErrNoPin
	}
	p, err := tlspin.Parse(s)
	if err != nil {
		return tlspin.Pin{}, fmt.Errorf("%w (%v)", ErrNoPin, err)
	}
	if p.IsZero() {
		return tlspin.Pin{}, fmt.Errorf("%w (an all-zero pin is not a pin)", ErrNoPin)
	}
	return p, nil
}

// Link is a parsed one-time link. The token is unexported: only url (for
// the request) and Scrub use it.
type Link struct {
	Host     string // host:port to dial
	Hostname string // without port
	token    string
}

// Redacted is the link without the token, for messages.
func (l Link) Redacted() string { return "https://" + l.Host + claimPathPrefix + "..." }

func (l Link) url() string { return "https://" + l.Host + claimPathPrefix + l.token }

// ParseLink accepts only https://host[:port]/claim/<token>, with the host
// rule of the phone app's claim code (claimuri.CheckURLHost: an IPv4
// address or an ASCII host name). Its errors never repeat the input (it
// holds the token).
func ParseLink(raw string) (Link, error) {
	bad := func(why string) (Link, error) {
		return Link{}, fmt.Errorf("%w: link: %s (want https://host:7660/claim/<token>)", ErrClaim, why)
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return bad("not a valid URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		return bad("plain http:// refused: the reply holds the device private key, so the claim must use https:// with the pinned console certificate")
	default:
		return bad("not an https:// URL")
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" {
		return bad("unexpected URL form")
	}
	if claimuri.CheckURLHost(u) != nil {
		return bad("the host must be an IPv4 address or an ASCII host name (IPv6 and international names are not supported; use the IPv4 link)")
	}
	tok, ok := strings.CutPrefix(u.EscapedPath(), claimPathPrefix)
	if !ok || !ValidToken(tok) {
		return bad("the path is not /claim/<token> with a complete token")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return bad("bad port")
	}
	return Link{Host: net.JoinHostPort(u.Hostname(), port), Hostname: u.Hostname(), token: tok}, nil
}

// ValidToken reports whether t is a complete base64url token.
func ValidToken(t string) bool {
	if len(t) != TokenLen {
		return false
	}
	for _, r := range t {
		if !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// NewHTTPClient returns the HTTP client for one claim: the shared pinned
// client (tlspin.HTTPClient: pinned TLS dial only, no plain dial, no
// proxy, no redirect, HTTP/1.1) with no keep-alive, a 16 KiB header cap
// and the claim timeout.
func NewHTTPClient(pin tlspin.Pin, timeout time.Duration) (*http.Client, error) {
	if pin.IsZero() {
		return nil, ErrNoPin
	}
	return tlspin.HTTPClient(pin, tlspin.HTTPOptions{Timeout: timeout, MaxHeaderBytes: MaxHeader})
}

// FetchConf is the older server-key mode: it POSTs the confirmation and
// returns the .conf the console generated, private key included (caller
// wipes).
func FetchConf(ctx context.Context, hc *http.Client, link Link) ([]byte, error) {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrClaim, link.Redacted(), fmt.Sprintf(format, a...))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, link.url(), strings.NewReader("confirm=1"))
	if err != nil {
		return nil, fail("cannot build the request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "lazywolf-client")
	resp, err := send(hc, req, link, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// From here on a 200 means the console has delivered the config, so
	// failures after it say the link may be used up.
	used := link.usedErr
	if err := status(resp.StatusCode, fail); err != nil {
		return nil, err
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/octet-stream" {
		return nil, used("the reply is not a device config (Content-Type %q)", mt)
	}
	return readBody(resp.Body, used)
}

// usedErr is a failure after the console has (or may have) delivered:
// it names the link and ends with LinkMaybeUsed.
func (l Link) usedErr(format string, a ...any) error {
	return classified(FailureReply, fmt.Errorf("%w: %s: %s; %s", ErrClaim, l.Redacted(), fmt.Sprintf(format, a...), LinkMaybeUsed))
}

// readBody reads a reply of at most MaxReplySize bytes (caller wipes).
func readBody(r io.Reader, used func(string, ...any) error) ([]byte, error) {
	buf := make([]byte, MaxReplySize+1)
	n, emptyReads := 0, 0
	for n < len(buf) {
		read, err := r.Read(buf[n:])
		n += read
		if err != nil {
			// An ordinary EOF terminates a short body. An actual
			// UnexpectedEOF from net/http means Content-Length/chunking
			// was truncated, even if the bytes so far happen to form JSON.
			if !errors.Is(err, io.EOF) {
				clear(buf)
				return nil, used("reading the reply: %v", err)
			}
			break
		}
		if read == 0 {
			emptyReads++
			if emptyReads == 100 {
				clear(buf)
				return nil, used("reading the reply: %v", io.ErrNoProgress)
			}
		} else {
			emptyReads = 0
		}
	}
	if n > MaxReplySize {
		clear(buf)
		return nil, used("the reply is larger than %d bytes", MaxReplySize)
	}
	return buf[:n], nil
}

// send sends one request to the link. consumes says whether the request
// can use up the link (the POST) or not (the GET probe), which decides
// what a failure after sending means.
func send(hc *http.Client, req *http.Request, link Link, consumes bool) (*http.Response, error) {
	var sent claimSent
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), sent.trace()))
	resp, err := hc.Do(req)
	if err == nil {
		return resp, nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // url.Error repeats the URL, token included
	}
	if errors.Is(err, tlspin.ErrMismatch) {
		return nil, classified(FailureUnused, fmt.Errorf("%w: %s: refused before sending anything: %w\n%s\nThe link is still unused.", ErrClaim, link.Redacted(), err, pinMismatchHint))
	}
	if !sent.maybe() {
		return nil, classified(FailureUnused, fmt.Errorf("%w: %s: the request was not sent (%w); the link is still unused, try again", ErrClaim, link.Redacted(), err))
	}
	if !consumes {
		return nil, classified(FailureUnused, fmt.Errorf("%w: %s: the console did not answer the check (%w); the link is still unused (the check cannot use it), try again", ErrClaim, link.Redacted(), err))
	}
	return nil, classified(FailureUncertain, fmt.Errorf("%w: %s: the request was sent but no complete reply came back (%w); %s", ErrClaim, link.Redacted(), err, LinkMaybeUsed))
}

// status maps the POST status codes shared by both modes; nil for 200.
func status(code int, fail func(string, ...any) error) error {
	switch code {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return classified(FailureGone, fail("the link is invalid, expired or already used (HTTP 404): ask the admin for a new one"))
	case http.StatusForbidden:
		return fail("the console refused the request (HTTP 403)")
	case http.StatusTooManyRequests:
		return classified(FailureThrottled, fail("too many claim requests from this address (HTTP 429): try again later"))
	case http.StatusServiceUnavailable:
		return fail("the console cannot issue a config right now (HTTP 503): ask the admin")
	default:
		return classified(FailureUncertain, fail("unexpected reply HTTP %d", code))
	}
}

// LinkMaybeUsed ends the message of a failure after the request may have
// reached the console.
const LinkMaybeUsed = "the link may be used up: run the same command once more; if it then reports HTTP 404, ask the admin to revoke this device and issue a new link"

// claimSent records, through httptrace, how far one claim request got.
type claimSent struct {
	gotConn atomic.Bool // a pinned TLS connection was handed to the request
}

func (s *claimSent) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { s.gotConn.Store(true) },
	}
}

// maybe reports whether the request may have reached the console. Before
// GotConn nothing was sent (dial, TLS and pin failures). Afterwards even
// WroteRequest.Err can describe a late flush failure, after enough bytes
// reached the console to consume the link. Treat that boundary conservatively.
func (s *claimSent) maybe() bool { return s.gotConn.Load() }

// Endpoints orders the endpoints: the claim link's host with the
// WireGuard port of the console's endpoint first (the console was just
// reachable there, so it is on the LAN), then the endpoints the server
// advertises (its configured, often public, address). An IPv6 link host
// is skipped (the client is IPv4 only). Without an advertised endpoint
// the WireGuard port is unknown and the list stays empty.
func Endpoints(linkHost string, conf []string) []string {
	if len(conf) == 0 {
		return conf
	}
	_, port, err := net.SplitHostPort(conf[0])
	if err != nil {
		return conf
	}
	if a, err := netip.ParseAddr(linkHost); err == nil && !a.Is4() {
		return conf
	}
	lan := net.JoinHostPort(linkHost, port)
	if endpoint.Check(lan) != nil || strings.EqualFold(lan, conf[0]) {
		return conf
	}
	return append([]string{lan}, conf...)
}

// Scrub removes the link's token from an error's text (belt and braces:
// no message here includes it).
func (l Link) Scrub(err error) error {
	if err == nil || l.token == "" || !strings.Contains(err.Error(), l.token) {
		return err
	}
	return &scrubbed{msg: strings.ReplaceAll(err.Error(), l.token, "..."), err: err}
}

type scrubbed struct {
	msg string
	err error
}

func (e *scrubbed) Error() string { return e.msg }
func (e *scrubbed) Unwrap() error { return e.err }

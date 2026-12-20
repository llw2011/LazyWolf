package claimclient

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

// Client-key claim (the default mode; server side:
// internal/console/claimkey.go, which holds the full contract).
//
//  1. A pinned GET of the link (it does not use the link up) must answer
//     200 with X-LazyWolf-Claim: client-key/1. Without it the console is
//     too old for client-key/1: the claim stops, link unused. No fallback to the
//     server-key mode happens on its own.
//  2. The key pair is made by the caller (Windows: here in Go, sealed
//     with DPAPI; Android: by the app, kept in the Keystore). The POST
//     body is exactly confirm=1&public_key=<base64>, with Accept:
//     application/json; the private key never leaves the device.
//  3. 200 application/json "lazywolf-claim/1": the reply must echo our
//     public key and must not carry a private_key field. The PSK is read
//     from a raw JSON buffer that is wiped afterwards.
//     400: the console refused the key; the link is still unused.
//     200 application/octet-stream (a console that ignored the key and
//     made one itself): the body is closed without a single Read (no
//     drain: net/http's client drops the connection when an unread body
//     is closed, and keep-alive is off anyway); reported as used up.
const (
	ModeHeader     = "X-LazyWolf-Claim"
	ModeClientKey  = "client-key/1"
	ReplyFormat    = "lazywolf-claim/1"
	maxErrorBody   = 4 << 10
	maxProbeDrain  = 64 << 10
	userAgent      = "lazywolf-client"
	formURLEncoded = "application/x-www-form-urlencoded"
)

// tooOldConsole is the message for a console without the client-key mode.
const tooOldConsole = "the console does not accept client-generated keys (its LazyWolf is too old for client-key/1): update LazyWolf on the server, or run claim with -server-key to let the console generate the key pair as before; the link is still unused"

// Reply is a checked client-key reply: the tunnel settings and the PSK,
// no private key. The caller zeroes it (Zero) when done. Endpoints are
// as the console sent them (not yet ordered, not yet checked; the
// caller's profile validation does that).
type Reply struct {
	DeviceID, DeviceName string
	Address              netip.Prefix
	DNS                  []netip.Addr
	MTU                  int // 0 = not set
	ServerPublicKey      keys.PublicKey
	PresharedKey         keys.PresharedKey
	AllowedIPs           []netip.Prefix
	PersistentKeepalive  int
	Endpoints            []string
	CatalogVersion       int    // optional capability; only known versions enable a catalog
	APIPrefix            string // optional well-known public API mount; empty means origin root
	// Relay is set when the console advertises a TLS relay in the claim
	// reply. Secret is 32 raw bytes; Zero clears it.
	Relay *RelayInfo
	// Path is the connect path from the console at claim time ("direct" or
	// "relay-tls"). Live mode still comes from the device catalog on connect.
	Path string
}

// RelayInfo is the optional claim relay object (url, pin, HELLO secret).
type RelayInfo struct {
	URL        string // host:port (no scheme)
	SPKISHA256 string // 64 lowercase hex
	Secret     []byte // 32 bytes; caller zeroes via Reply.Zero
}

// Zero wipes the preshared key and relay secret.
func (r *Reply) Zero() {
	r.PresharedKey.Zero()
	if r.Relay != nil {
		clear(r.Relay.Secret)
		r.Relay.Secret = nil
	}
}

// ClaimKey runs the client-key claim for pub (the caller's key pair): the
// probe, the POST and the reply checks. On success the link is used up
// and the device is active on the server with pub.
func ClaimKey(ctx context.Context, hc *http.Client, link Link, pub keys.PublicKey) (Reply, error) {
	if pub.IsZero() {
		return Reply{}, fmt.Errorf("%w: no public key; the link is still unused", ErrClaim)
	}
	if err := Probe(ctx, hc, link); err != nil {
		return Reply{}, err
	}
	b, err := PostKey(ctx, hc, link, pub)
	if err != nil {
		return Reply{}, err
	}
	defer clear(b)
	r, err := ParseReply(b, pub)
	if err != nil {
		return Reply{}, link.usedErr("%v", err)
	}
	return r, nil
}

// Probe checks, without using the link, that it is open and that the
// console offers the client-key mode.
func Probe(ctx context.Context, hc *http.Client, link Link) error {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrClaim, link.Redacted(), fmt.Sprintf(format, a...))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link.url(), nil)
	if err != nil {
		return fail("cannot build the request")
	}
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", userAgent)
	resp, err := send(hc, req, link, false)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeDrain))
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return classified(FailureGone, fail("the link is invalid, expired or already used (HTTP 404): ask the admin for a new one"))
	case http.StatusTooManyRequests:
		return classified(FailureThrottled, fail("too many claim requests from this address (HTTP 429): try again later; the link is still unused"))
	default:
		return classified(FailureUnused, fail("unexpected reply HTTP %d to the check; the link is still unused", resp.StatusCode))
	}
	for _, v := range resp.Header.Values(ModeHeader) {
		for _, m := range strings.Split(v, ",") {
			if strings.TrimSpace(m) == ModeClientKey {
				return nil
			}
		}
	}
	return classified(FailureOldServer, fail("%s", tooOldConsole))
}

// PostKey sends the public key and returns the JSON reply (caller wipes
// it).
func PostKey(ctx context.Context, hc *http.Client, link Link, pub keys.PublicKey) ([]byte, error) {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrClaim, link.Redacted(), fmt.Sprintf(format, a...))
	}
	form := url.Values{"confirm": {"1"}, "public_key": {pub.String()}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, link.url(), strings.NewReader(form))
	if err != nil {
		return nil, fail("cannot build the request")
	}
	req.Header.Set("Content-Type", formURLEncoded)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := send(hc, req, link, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadRequest {
		return nil, fail("the console refused the request (HTTP 400: %s); the link is still unused", serverMessage(resp.Body))
	}
	if err := status(resp.StatusCode, fail); err != nil {
		return nil, err
	}
	switch mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt {
	case "application/json":
	case "application/octet-stream":
		// Not read at all, not even drained: it would hold a private key
		// made by the console. The deferred Close is the only call on the
		// body; the transport then closes the connection without reading
		// the rest (bytes already buffered by TLS stay in its buffer).
		return nil, classified(FailureReply, fmt.Errorf("%w: %s: the console ignored the public key and sent a config with a key pair it generated itself; it was discarded unread. The link is used up and the device is active with that key: ask the admin to revoke the device and issue a new link (and to update LazyWolf on the server)", ErrClaim, link.Redacted()))
	default:
		return nil, link.usedErr("the reply is not a claim reply (Content-Type %q)", mt)
	}
	return readBody(resp.Body, link.usedErr)
}

// serverMessage returns the "message" of a console JSON error, cut to one
// printable line.
func serverMessage(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, maxErrorBody))
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(b, &e) != nil || (e.Message == "" && e.Error == "") {
		return "no details"
	}
	m := e.Message
	if m == "" {
		m = e.Error
	}
	m = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, m)
	if len(m) > 300 {
		m = m[:300] + "..."
	}
	return m
}

// replyJSON mirrors the console's reply. PresharedKey stays raw so the
// secret is only in buffers that are wiped; PrivateKey exists only to
// detect (and refuse) a reply that carries one.
type replyJSON struct {
	Format string `json:"format"`
	Device struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"device"`
	PublicKey           string          `json:"public_key"`
	Address             string          `json:"address"`
	DNS                 []string        `json:"dns"`
	MTU                 int             `json:"mtu"`
	ServerPublicKey     string          `json:"server_public_key"`
	PresharedKey        json.RawMessage `json:"preshared_key"`
	PrivateKey          json.RawMessage `json:"private_key"`
	AllowedIPs          []string        `json:"allowed_ips"`
	Endpoints           []string        `json:"endpoints"`
	PersistentKeepalive int             `json:"persistent_keepalive"`
	CatalogVersion      int             `json:"catalog_version,omitempty"`
	APIPrefix           string          `json:"api_prefix,omitempty"`
	Relay               *relayJSON      `json:"relay,omitempty"`
	Path                string          `json:"path,omitempty"`
}

type relayJSON struct {
	URL        string `json:"url"`
	SPKISHA256 string `json:"spki_sha256"`
	Secret     string `json:"secret"`
}

// ParseReply checks the JSON reply b to the key pub. Errors name the
// field, never a value.
func ParseReply(b []byte, pub keys.PublicKey) (Reply, error) {
	var r replyJSON
	defer func() { clear(r.PresharedKey); clear(r.PrivateKey) }()
	bad := func(what string) (Reply, error) {
		return Reply{}, fmt.Errorf("the claim reply is unusable: %s", what)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&r); err != nil {
		return bad("not valid JSON")
	}
	if dec.More() {
		return bad("trailing data after the JSON object")
	}
	if r.PrivateKey != nil {
		return bad("it carries a private_key field; this client only accepts replies without one, so it was not used")
	}
	if r.Format != ReplyFormat {
		return bad(fmt.Sprintf("format is not %q", ReplyFormat))
	}
	if r.PublicKey != pub.String() {
		return bad("public_key is not the key this client sent")
	}
	path := strings.TrimSpace(r.Path)
	switch path {
	case "", "direct", "relay-tls":
	default:
		return bad("path is not direct or relay-tls")
	}
	if path == "" {
		path = "direct"
	}
	c := Reply{DeviceID: r.Device.ID, DeviceName: r.Device.Name, Endpoints: r.Endpoints, CatalogVersion: r.CatalogVersion, Path: path}
	if p, err := devicecatalog.CanonicalAPIPrefix(r.APIPrefix); err == nil {
		c.APIPrefix = p
	}
	// An unknown api_prefix is ignored (empty) so a typo cannot fail a
	// claim that has already been consumed; later catalog reads may still
	// discover the well-known public prefix after a root-path 404.
	var err error
	if c.Address, err = netip.ParsePrefix(r.Address); err != nil || !c.Address.Addr().Is4() || c.Address.Bits() != 32 {
		return bad("address is not an IPv4 /32")
	}
	for _, d := range r.DNS {
		a, err := netip.ParseAddr(d)
		if err != nil || !a.Is4() {
			return bad("dns holds a non-IPv4 address")
		}
		c.DNS = append(c.DNS, a)
	}
	c.MTU = r.MTU
	if c.ServerPublicKey, err = keys.ParsePublicKey(r.ServerPublicKey); err != nil || c.ServerPublicKey.IsZero() {
		return bad("server_public_key is not a WireGuard public key")
	}
	if c.ServerPublicKey == pub {
		return bad("server_public_key equals this client's key")
	}
	raw := r.PresharedKey
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return bad("preshared_key missing or not a string")
	}
	if c.PresharedKey, err = keys.ParsePresharedKey(raw[1 : len(raw)-1]); err != nil || c.PresharedKey.IsZero() {
		c.Zero()
		return bad("preshared_key is not a WireGuard preshared key")
	}
	for _, a := range r.AllowedIPs {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			c.Zero()
			return bad("allowed_ips holds an invalid prefix")
		}
		c.AllowedIPs = append(c.AllowedIPs, p)
	}
	c.PersistentKeepalive = r.PersistentKeepalive
	if r.Relay != nil {
		info, err := parseRelayJSON(r.Relay)
		if err != nil {
			c.Zero()
			return bad(err.Error())
		}
		c.Relay = info
	}
	// Endpoints and every range check go through the caller's profile
	// validation.
	return c, nil
}

func parseRelayJSON(r *relayJSON) (*RelayInfo, error) {
	if r == nil {
		return nil, nil
	}
	url := strings.TrimSpace(r.URL)
	url = strings.TrimPrefix(strings.TrimPrefix(url, "relay-tls://"), "relay://")
	if url == "" || strings.Contains(url, "://") {
		return nil, errors.New("relay.url is not host:port")
	}
	host, port, err := net.SplitHostPort(url)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("relay.url is not host:port")
	}
	pin, err := tlspin.Parse(r.SPKISHA256)
	if err != nil || pin.IsZero() {
		return nil, errors.New("relay.spki_sha256 is not a TLS pin")
	}
	raw, err := hex.DecodeString(r.Secret)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("relay.secret is not 32 hex-encoded bytes")
	}
	return &RelayInfo{URL: net.JoinHostPort(host, port), SPKISHA256: pin.String(), Secret: raw}, nil
}

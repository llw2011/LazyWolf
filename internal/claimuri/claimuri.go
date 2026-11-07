// Package claimuri builds and parses the lazywolf:// claim URI that the
// console shows as a QR code for a one-time claim link, so a phone
// (the Android client) can scan the link together with the console
// TLS pin instead of typing both:
//
//	lazywolf://claim?v=1&u=<query-escaped https claim URL>&spki=<64 hex>
//
// u is the console's one-time link https://host[:port]/claim/<token>
// (the same form 'lazywolf client claim' accepts) and spki the console
// certificate's public key SHA-256 that the claim connection must be
// pinned to. The URI holds the claim token: it is a capability, shown
// once, and errors here never repeat the input.
//
// The parser is strict on purpose (a scanned code is untrusted input):
// scheme, host and path exactly lazywolf://claim? (ASCII case ignored
// there only, since QR generators may upper-case text for the denser
// alphanumeric mode; the query stays case-sensitive and Build writes
// lower case), version 1 only, exactly the parameters v,
// u and spki once each, no fragment, at most MaxLen bytes, and a link
// host that is an IPv4 address or an ASCII host name (CheckHost, the
// same rule 'lazywolf client claim' applies). It uses the standard
// library only, so it builds for every client platform.
package claimuri

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	// Prefix starts every claim URI (scheme, host and path, then the query).
	Prefix = "lazywolf://claim?"
	// Version is the only URI version this package reads and writes.
	Version = "1"
	// MaxLen caps the whole URI. A real one is about 180 bytes; the
	// longest Build can make is WorstLen. The rest is room for another
	// valid escaping of u, and the QR code stays small.
	MaxLen = 512
	// WorstLen is the longest URI Build makes: a 253-character host name,
	// port 65535 and the 43-character token, after query escaping.
	WorstLen = len(Prefix+"v="+Version+"&u=") + len("https%3A%2F%2F") + MaxHostLen + len("%3A65535") +
		len("%2Fclaim%2F") + TokenLen + len("&spki=") + SPKILen
	// MaxHostLen is the longest host name CheckHost accepts.
	MaxHostLen = 253
	// ClaimPath is the console route of the one-time link.
	ClaimPath = "/claim/"
	// TokenLen is the claim token length: 32 bytes, base64url without padding.
	TokenLen = 43
	// SPKILen is the pin length: SHA-256 as lowercase hex (all zero is refused).
	SPKILen = 64
)

// ErrInvalid wraps every refusal.
var ErrInvalid = errors.New("claimuri: not a LazyWolf claim code")

func bad(why string) error { return fmt.Errorf("%w: %s", ErrInvalid, why) }

// Claim is a parsed claim URI.
type Claim struct {
	URL  string // https://host[:port]/claim/<token>, as given
	SPKI string // 64 lowercase hex digits
}

// Host is the URL's host[:port] (no token), for messages.
func (c Claim) Host() string {
	u, err := url.Parse(c.URL)
	if err != nil {
		return ""
	}
	return u.Host
}

// Build returns the claim URI for a one-time link and the console pin.
// Both are checked as Parse checks them, so Parse(Build(u, p)) gives
// u and p back.
func Build(claimURL, spki string) (string, error) {
	if err := checkURL(claimURL); err != nil {
		return "", err
	}
	if !validSPKI(spki) {
		return "", bad("spki is not 64 lowercase hex digits (and not all zero)")
	}
	s := Prefix + "v=" + Version + "&u=" + url.QueryEscape(claimURL) + "&spki=" + spki
	if len(s) > MaxLen {
		return "", bad("longer than " + strconv.Itoa(MaxLen) + " bytes")
	}
	return s, nil
}

// Parse reads a claim URI.
func Parse(s string) (Claim, error) {
	if len(s) > MaxLen {
		return Claim{}, bad("longer than " + strconv.Itoa(MaxLen) + " bytes")
	}
	if !hasPrefixFold(s) {
		return Claim{}, bad("not a lazywolf://claim? URI")
	}
	q := s[len(Prefix):]
	if strings.ContainsAny(q, "#; \t\r\n") {
		return Claim{}, bad("unexpected character in the query")
	}
	var v, u, spki string
	var seen [3]bool
	for _, p := range strings.Split(q, "&") {
		k, val, ok := strings.Cut(p, "=")
		if !ok || val == "" {
			return Claim{}, bad("parameter without a value")
		}
		i := -1
		switch k {
		case "v":
			i, v = 0, val
		case "u":
			i, u = 1, val
		case "spki":
			i, spki = 2, val
		default:
			return Claim{}, bad("unknown parameter")
		}
		if seen[i] {
			return Claim{}, bad("repeated parameter")
		}
		seen[i] = true
	}
	if !seen[0] || !seen[1] || !seen[2] {
		return Claim{}, bad("needs exactly the parameters v, u and spki")
	}
	if v != Version {
		return Claim{}, bad("unsupported version (this app reads v=" + Version + ")")
	}
	if !validSPKI(spki) {
		return Claim{}, bad("spki is not 64 lowercase hex digits (and not all zero)")
	}
	raw, err := url.QueryUnescape(u)
	if err != nil {
		return Claim{}, bad("u is not query-escaped")
	}
	if err := checkURL(raw); err != nil {
		return Claim{}, err
	}
	return Claim{URL: raw, SPKI: spki}, nil
}

// hasPrefixFold reports whether s starts with Prefix, ignoring ASCII case
// only (a non-ASCII byte never matches, so no Unicode folding such as the
// Kelvin sign applies).
func hasPrefixFold(s string) bool {
	if len(s) < len(Prefix) {
		return false
	}
	for i := 0; i < len(Prefix); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != Prefix[i] {
			return false
		}
	}
	return true
}

// checkURL accepts only https://host[:port]/claim/<token>, the rules of
// 'lazywolf client claim', with the scheme in lowercase.
func checkURL(raw string) error {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n\\") {
		return bad("u is not a claim link")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return bad("u is not a valid URL")
	}
	if u.Scheme != "https" || !strings.HasPrefix(raw, "https://") {
		return bad("u is not an https:// link")
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Hostname() == "" {
		return bad("u has an unexpected URL form")
	}
	if err := CheckURLHost(u); err != nil {
		return err
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 || p[0] == '0' {
			return bad("u has a bad port")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return bad("u has a bad port")
	}
	if u.EscapedPath() != u.Path {
		return bad("u has an escaped path")
	}
	tok, ok := strings.CutPrefix(u.Path, ClaimPath)
	if !ok || !validToken(tok) {
		return bad("u is not /claim/<token> with a complete token")
	}
	return nil
}

func validToken(t string) bool {
	if len(t) != TokenLen {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validSPKI(s string) bool {
	if len(s) != SPKILen || s == strings.Repeat("0", SPKILen) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// CheckHost accepts the host of a claim link (no port, no brackets): an
// IPv4 address in dotted decimal, or an ASCII host name of LDH labels
// (letters, digits and inner hyphens, 1 to 63 characters each, at most
// MaxHostLen in all, no trailing dot). Refused: IPv6 literals (with or
// without a zone; the client is IPv4 only), non-ASCII and IDN names
// (including the xn-- form: a look-alike name is easy to miss on a phone
// screen), and names whose last label is a number or 0x-hex, which
// resolvers may read as a malformed IPv4 address (1.2.3, 0x7f.1).
func CheckHost(h string) error {
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Is4() {
			return nil
		}
		return bad("the link host is an IPv6 address (use the IPv4 link)")
	}
	if h == "" || len(h) > MaxHostLen {
		return bad("the link host is empty or longer than " + strconv.Itoa(MaxHostLen) + " characters")
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !ldhLabel(l) {
			return bad("the link host is not an IPv4 address or an ASCII host name")
		}
		if len(l) >= 4 && strings.EqualFold(l[:4], "xn--") {
			return bad("international (IDN) host names are not supported")
		}
	}
	if last := strings.ToLower(labels[len(labels)-1]); numeric(last) || strings.HasPrefix(last, "0x") && hexDigits(last[2:]) {
		return bad("the link host looks like a malformed IPv4 address")
	}
	return nil
}

// CheckURLHost applies CheckHost to a parsed link; its raw host must not
// use brackets or percent-escapes either.
func CheckURLHost(u *url.URL) error {
	if strings.ContainsAny(u.Host, "[]%") {
		return bad("the link host is not an IPv4 address or an ASCII host name")
	}
	return CheckHost(u.Hostname())
}

// IsLoopbackHost reports a host (no port, no brackets) that reaches this
// machine only: localhost or a loopback address (127/8, ::1, also
// IPv4-mapped or with a zone). The console uses it to warn that a phone
// cannot open such a link, the console CLI for its plain-http rule.
func IsLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.Unmap().IsLoopback()
}

func ldhLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func numeric(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func hexDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

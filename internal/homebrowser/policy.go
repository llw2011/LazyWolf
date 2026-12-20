// Package homebrowser confines a temporary browser session to a shared site.
package homebrowser

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"lazywolf/internal/claimuri"
)

// Policy grants one HTTP(S) origin. Its zero value denies every request.
// The starting path is a landing page, not a path-level access control.
type Policy struct {
	start             string
	scheme            string
	host              string
	dynamic           bool
	dashboard         bool
	certificateSHA256 string
	allowExpired      bool
}

// WithCertificateSHA256 binds an explicit exception to this HTTPS origin.
// A blank digest leaves normal platform verification in force. Rebuilding a
// policy from a URL alone deliberately discards any earlier exception.
func (p Policy) WithCertificateSHA256(pin string, allowExpired bool) (Policy, error) {
	if p.start == "" || (pin == "" && allowExpired) {
		return Policy{}, ErrInvalidSession
	}
	if pin != "" {
		if p.scheme != "https" || len(pin) != 64 || pin != strings.ToLower(pin) || strings.Trim(pin, "0") == "" {
			return Policy{}, ErrInvalidSession
		}
		if _, err := hex.DecodeString(pin); err != nil {
			return Policy{}, ErrInvalidSession
		}
	}
	p.certificateSHA256, p.allowExpired = pin, allowExpired
	return p, nil
}

func (p Policy) CertificateSHA256() string     { return p.certificateSHA256 }
func (p Policy) AllowExpiredCertificate() bool { return p.allowExpired }

func NewDynamicPolicy(startURL string) (Policy, error) {
	p, err := NewPolicy(startURL)
	if err != nil {
		return Policy{}, err
	}
	p.dynamic = true
	return p, nil
}

func (p Policy) Dynamic() bool { return p.dynamic }

// NewDashboardPolicy enables repaint events but no site interaction. The
// serving host enforces it even when a viewer sends legacy input messages.
func NewDashboardPolicy(startURL string) (Policy, error) {
	p, err := NewDynamicPolicy(startURL)
	if err != nil {
		return Policy{}, err
	}
	p.dashboard = true
	return p, nil
}

func (p Policy) Dashboard() bool { return p.dashboard }

// NewPolicy accepts the landing page selected by the administrator.
func NewPolicy(startURL string) (Policy, error) {
	u, ok := pageURL(startURL)
	if !ok {
		// Never repeat a rejected URL: it can contain credentials.
		return Policy{}, errors.New("homebrowser: invalid start URL")
	}
	return Policy{start: u.String(), scheme: u.Scheme, host: u.Host}, nil
}

// StartURL returns the canonical landing page.
func (p Policy) StartURL() string { return p.start }

// Allows checks a fully resolved absolute URL. Call it for every navigation,
// redirect and subresource. The transport must independently pin its target
// and prevent the renderer from opening other network connections.
func (p Policy) Allows(rawURL string) bool {
	if p.start == "" {
		return false
	}
	u, ok := pageURL(rawURL)
	return ok && u.Scheme == p.scheme && u.Host == p.host
}

func pageURL(raw string) (*url.URL, bool) {
	// Browsers can silently strip spaces and controls or translate backslashes
	// into slashes. Check the query too, which net/url leaves uninterpreted.
	if strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return nil, false
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || !utf8.ValidString(decoded) || strings.IndexFunc(decoded, func(r rune) bool {
		return r == '\\' || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) >= 0 {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		u.Opaque != "" || strings.HasSuffix(u.Host, ":") || strings.HasPrefix(u.Path, "//") {
		return nil, false
	}
	// Match invitation host rules before folding case. This rejects escaped
	// authorities, IDNs, malformed IPv4 forms, zones and bracketed hosts.
	if claimuri.CheckURLHost(u) != nil {
		return nil, false
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil && !ip.IsLoopback() && !ip.IsGlobalUnicast() {
		return nil, false
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return nil, false
		}
		if !(u.Scheme == "http" && port == "80" || u.Scheme == "https" && port == "443") {
			host += ":" + port
		}
	}
	u.Host = host
	if u.Path == "" {
		u.Path = "/"
	}
	return u, true
}

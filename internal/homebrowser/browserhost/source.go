// Package browserhost renders a single, administrator-selected site.
// The browser never receives its real origin, headers or network access.
package browserhost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"lazywolf/internal/homebrowser"
)

const maxPage = 1 << 20

// Avoid wrapping network errors. Even error strings must not expose the
// host address, headers or document to the remote viewer.
var errPage = errors.New("homebrowser: local page unavailable")

// Stable categories for the administrator. Never retain a transport error,
// response header, redirect destination or a page fragment in these errors.
var (
	ErrPageUnreachable = fmt.Errorf("%w: connection failed", errPage)
	ErrPageTLS         = fmt.Errorf("%w: certificate rejected", errPage)
	ErrPageHTTPS       = fmt.Errorf("%w: HTTPS redirect", errPage)
	ErrPageRedirect    = fmt.Errorf("%w: redirect", errPage)
	ErrPageLogin       = fmt.Errorf("%w: access denied", errPage)
	ErrPageHTTP        = fmt.Errorf("%w: HTTP failure", errPage)
	ErrPageContent     = fmt.Errorf("%w: incompatible content", errPage)
)

func endpoint(p homebrowser.Policy) (netip.AddrPort, error) {
	u, err := url.Parse(p.StartURL())
	if err != nil || p.StartURL() != u.Scheme+"://"+u.Host+"/" {
		return netip.AddrPort{}, homebrowser.ErrInvalidSession
	}
	return localAddress(u)
}

func localAddress(u *url.URL) (netip.AddrPort, error) {
	var no netip.AddrPort
	if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Host == "" || u.Opaque != "" {
		return no, homebrowser.ErrInvalidSession
	}
	authority := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			authority += ":443"
		} else {
			authority += ":80"
		}
	}
	a, err := netip.ParseAddrPort(authority)
	if err != nil || !a.Addr().Is4() || a.Port() == 0 || !(a.Addr().IsLoopback() || a.Addr().IsPrivate()) {
		return no, homebrowser.ErrInvalidSession
	}
	return a, nil
}

func fetch(ctx context.Context, p homebrowser.Policy) ([]byte, error) {
	b, _, err := windowPage(ctx, p)
	return b, err
}

func windowPage(ctx context.Context, p homebrowser.Policy) ([]byte, *url.URL, error) {
	target, err := endpoint(p)
	if err != nil {
		return nil, nil, err
	}
	return landing(ctx, target, p.StartURL(), &p)
}

// CheckWindow uses exactly the renderer's loader. It doesn't start a browser,
// run scripts, fetch subresources, or pass page data on to the administrator.
func CheckWindow(ctx context.Context, start string) error {
	_, err := InspectWindow(ctx, start, "", false)
	return err
}

// InspectWindow returns the final URL solely for deciding whether to save an
// HTTPS origin. A redirect path or query must never be logged or persisted.
func InspectWindow(ctx context.Context, start, pin string, allowExpired bool) (string, error) {
	p, err := homebrowser.NewPolicy(start)
	if err != nil {
		return "", err
	}
	if pin != "" || allowExpired {
		p, err = p.WithCertificateSHA256(pin, allowExpired)
		if err != nil {
			return "", err
		}
	}
	b, final, err := windowPage(ctx, p)
	clear(b)
	if err != nil {
		return "", err
	}
	return final.String(), nil
}

// CheckWeb is for a normal forwarded website, not a renderer permission.
// Only probe a fixed LAN address, never a domain or a link-local address.
func CheckWeb(ctx context.Context, target netip.AddrPort, secure bool) error {
	ip := target.Addr()
	if !ip.Is4() || !(ip.IsPrivate() || ip.IsLoopback()) || target.Port() == 0 {
		return homebrowser.ErrInvalidSession
	}
	scheme := "http://"
	if secure {
		scheme = "https://"
	}
	_, _, err := landing(ctx, target, scheme+target.String()+"/", nil)
	return err
}

const maxWindowRedirects = 5

// The chain has a single time budget. Each hop gets a fresh GET without
// credentials, cookies, proxy, Referer or any response-derived headers.
func landing(ctx context.Context, target netip.AddrPort, start string, window *homebrowser.Policy) ([]byte, *url.URL, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	seen := make(map[string]bool)
	for {
		if seen[start] || len(seen) > maxWindowRedirects {
			return nil, nil, ErrPageRedirect
		}
		seen[start] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, start, nil)
		if err != nil {
			return nil, nil, errPage
		}
		req.Header.Set("Accept", "text/html")
		res, err := requestSite(req, target, window)
		if err != nil {
			return nil, nil, err
		}
		if res.StatusCode < 300 || res.StatusCode >= 400 {
			b, err := readLanding(ctx, res, window != nil)
			res.Body.Close()
			if err != nil || window == nil {
				return b, req.URL, err
			}
			// Some appliances send a tiny HTML forwarding page in place
			// of a Location header. Never run its code. The same location,
			// origin and hop limits apply to an extracted literal.
			location := redirectStub(b)
			if location == "" {
				return b, req.URL, nil
			}
			clear(b)
			res = &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {location}}}
		} else {
			res.Body.Close()
		}
		if window == nil {
			if u, e := res.Location(); e == nil && u.Scheme == "https" && req.URL.Scheme == "http" {
				return nil, nil, ErrPageHTTPS
			}
			return nil, nil, ErrPageRedirect
		}
		start, target, err = windowRedirect(req.URL, target, res)
		if err != nil {
			return nil, nil, err
		}
	}
}

// A location can select another page on this origin or upgrade to HTTPS on
// the same device. It cannot grant a new host, arbitrary port or downgrade.
func windowRedirect(from *url.URL, target netip.AddrPort, res *http.Response) (string, netip.AddrPort, error) {
	var no netip.AddrPort
	switch res.StatusCode {
	case 301, 302, 303, 307, 308:
	default:
		return "", no, ErrPageRedirect
	}
	loc := res.Header.Get("Location")
	if len(res.Header.Values("Location")) != 1 || loc == "" || len(loc) > 4096 ||
		strings.HasPrefix(loc, "//") || strings.ContainsAny(loc, "\\#") {
		return "", no, ErrPageRedirect
	}
	u, err := from.Parse(loc)
	if err != nil || len(u.String()) > 4096 {
		return "", no, ErrPageRedirect
	}
	next, err := localAddress(u)
	if err != nil || next.Addr() != target.Addr() {
		return "", no, ErrPageRedirect
	}
	upgrade := from.Scheme == "http" && u.Scheme == "https"
	if (u.Scheme != from.Scheme && !upgrade) ||
		(next.Port() != target.Port() && !(upgrade && target.Port() == 80 && next.Port() == 443)) {
		return "", no, ErrPageRedirect
	}
	p, err := homebrowser.NewPolicy(u.String())
	if err != nil {
		return "", no, ErrPageRedirect
	}
	return p.StartURL(), next, nil
}

func readLanding(ctx context.Context, res *http.Response, window bool) ([]byte, error) {
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		if !window && res.StatusCode == http.StatusUnauthorized && res.Header.Get("WWW-Authenticate") != "" {
			return nil, nil // a regular browser can answer an authentication challenge
		}
		return nil, ErrPageLogin
	case res.StatusCode != http.StatusOK:
		return nil, ErrPageHTTP
	case len(res.Header.Values("Content-Disposition")) != 0 || len(res.Header.Values("Content-Type")) != 1:
		return nil, ErrPageContent
	}
	kind, params, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || kind != "text/html" {
		return nil, ErrPageContent
	}
	if !window {
		var first [1]byte
		if _, err := io.ReadFull(res.Body, first[:]); err != nil {
			return nil, ErrPageContent
		}
		return nil, nil
	}
	if res.ContentLength > maxPage || res.Uncompressed || len(res.Header.Values("Content-Encoding")) != 0 ||
		params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") {
		return nil, ErrPageContent
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxPage+1))
	if err != nil || len(b) == 0 || len(b) > maxPage || !utf8.Valid(b) || ctx.Err() != nil {
		clear(b)
		return nil, ErrPageContent
	}
	return b, nil
}

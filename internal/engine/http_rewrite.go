package engine

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// rewriteHTTPOriginURL changes only this HTTP origin, without resolving DNS,
// accepting aliases or downgrading HTTPS. Relative paths and external URLs
// retain their original spelling. Explicit :80 and its omitted form agree.
func rewriteHTTPOriginURL(value, fromAuthority, toAuthority string) string {
	u, err := url.Parse(value)
	if err != nil || u.User != nil || u.Host == "" || u.Opaque != "" ||
		u.Scheme != "" && !strings.EqualFold(u.Scheme, "http") {
		return value
	}
	match := strings.EqualFold(u.Host, fromAuthority)
	if !match && strings.HasSuffix(fromAuthority, ":80") {
		match = strings.EqualFold(u.Host, strings.TrimSuffix(fromAuthority, ":80"))
	}
	if !match {
		return value
	}
	u.Host = toAuthority
	return u.String()
}

// Header values normally arrive validated by http.Transport. Keep this
// boundary explicit so a future transport cannot introduce response splitting.
func validHTTPResponseValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 && value[i] != '\t' || value[i] == 0x7f {
			return false
		}
	}
	return true
}

func rewriteHTTPResponseHeaders(header http.Header, targetAuthority, virtualAuthority, vip string) error {
	for _, name := range []string{"Location", "Set-Cookie"} {
		for _, value := range header.Values(name) {
			if !validHTTPResponseValue(value) {
				return errors.New("invalid upstream response header")
			}
		}
	}
	if values := header.Values("Location"); len(values) != 0 {
		mapped := make([]string, len(values))
		for i, value := range values {
			mapped[i] = rewriteHTTPOriginURL(value, targetAuthority, virtualAuthority)
		}
		header["Location"] = mapped
	}
	if values := header.Values("Set-Cookie"); len(values) != 0 {
		host, _, err := net.SplitHostPort(targetAuthority)
		if err != nil {
			return errors.New("invalid upstream authority")
		}
		mapped := make([]string, len(values))
		for i, value := range values {
			mapped[i] = rewriteHTTPCookieDomain(value, host, vip)
		}
		header["Set-Cookie"] = mapped
	}
	return nil
}

// Only a single, valid Domain equal to the target hostname is translated.
// Never convert an invalid domain or an unrelated parent domain into a valid
// cookie for the VIP, and preserve Path, Secure, HttpOnly, SameSite and every
// other attribute verbatim rather than reserializing the parsed cookie.
func rewriteHTTPCookieDomain(value, targetHost, vip string) string {
	cookie, err := http.ParseSetCookie(value)
	if err != nil || cookie.Valid() != nil || !strings.EqualFold(strings.TrimPrefix(cookie.Domain, "."), targetHost) {
		return value
	}
	parts := strings.Split(value, ";")
	index := -1
	for i := 1; i < len(parts); i++ {
		name, _, found := strings.Cut(parts[i], "=")
		if strings.EqualFold(strings.TrimSpace(name), "Domain") {
			if !found || index >= 0 {
				return value
			}
			index = i
		}
	}
	if index < 0 {
		return value
	}
	name, domain, _ := strings.Cut(parts[index], "=")
	if !strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(domain), "."), targetHost) {
		return value
	}
	parts[index] = name + "=" + vip
	return strings.Join(parts, ";")
}

package console

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/ota"
)

var (
	errOfficialMissing = errors.New("official update not published")
	errOfficialSource  = errors.New("invalid official update source")
)

func officialHost(host string) bool {
	if !strings.Contains(host, ".") || claimuri.CheckHost(host) != nil || net.ParseIP(host) != nil {
		return false
	}
	switch host[strings.LastIndexByte(host, '.')+1:] {
	case "localhost", "lan", "local", "localdomain", "home", "internal", "corp", "intranet", "private",
		"onion", "arpa", "alt", "test", "example", "invalid":
		return false
	}
	return true
}

// Normalize a static HTTPS directory, never a package URL or a template.
func normalizeOfficialSource(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 512 || strings.ContainsAny(raw, "?#%\\") {
		return "", errOfficialSource
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" ||
		u.Host == "" || strings.HasSuffix(u.Host, ":") || u.EscapedPath() != u.Path ||
		claimuri.CheckURLHost(u) != nil || !officialHost(strings.ToLower(u.Hostname())) {
		return "", errOfficialSource
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || port != strconv.Itoa(n) {
			return "", errOfficialSource
		}
	}
	dir := strings.TrimSuffix(u.Path, "/")
	if dir != "" && (dir == "/" || dir != path.Clean(dir)) {
		return "", errOfficialSource
	}
	switch strings.ToLower(path.Ext(dir)) {
	case ".lwupdate", ".zip", ".apk", ".exe":
		return "", errOfficialSource
	}
	for _, c := range dir {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("/-_.~", c)) {
			return "", errOfficialSource
		}
	}
	out := "https://" + strings.ToLower(u.Host) + dir + "/"
	if len(out) > 512 {
		return "", errOfficialSource
	}
	return out, nil
}

// IsGlobalUnicast also includes documentation, benchmark, shared and
// transition addresses. Do not let a configured host select them.
var officialExcluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3fff::/20"),
}

var officialIPv6 = netip.MustParsePrefix("2000::/3")

func officialAddresses(ips []netip.Addr, local []net.Addr) bool {
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is6() && !officialIPv6.Contains(ip) {
			return false
		}
		for _, prefix := range officialExcluded {
			if prefix.Contains(ip) {
				return false
			}
		}
		for _, addr := range local {
			if own, ok := addr.(*net.IPNet); ok && own.IP.Equal(net.IP(ip.AsSlice())) {
				return false
			}
		}
	}
	return len(ips) > 0
}

func officialDial(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || !officialHost(strings.ToLower(host)) {
		return nil, errOfficialSource
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// Resolve the absolute name only once. Validate every answer before
	// dialing any numeric endpoint, preserving the original TLS name.
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, ota.ErrUnavailable
	}
	local, err := net.InterfaceAddrs()
	if err != nil || !officialAddresses(ips, local) {
		return nil, errOfficialSource
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	for _, ip := range ips {
		if conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port)); err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, ota.ErrUnavailable
}

func noOfficialRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// net/http may detach a pooled dial from its original request. This client
// never reuses a connection, so a disabled check also cancels its DNS/dial.
type officialTransport struct{}

func (officialTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, errOfficialSource
	}
	tr := &http.Transport{
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			return officialDial(req.Context(), network, addr)
		},
		DisableCompression:     true,
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return tr.RoundTrip(req)
}

func officialHTTPClient() *http.Client {
	return &http.Client{
		CheckRedirect: noOfficialRedirect,
		Timeout:       15 * time.Minute,
		Transport:     officialTransport{},
	}
}

// source is the normalized directory. A nil writer skips the body after
// authenticating the release. No client identity or session travels upstream.
func fetchOfficial(ctx context.Context, client *http.Client, source, product string, key ed25519.PublicKey,
	accept func(ota.Signed) (io.Writer, error), progress func(int64, int64)) (ota.Signed, error) {
	if !validUpdateProduct(product) || client == nil || accept == nil || !strings.HasSuffix(source, "/") {
		return ota.Signed{}, errOfficialSource
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source+product+".lwupdate", nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.RawQuery != "" || req.URL.Fragment != "" {
		return ota.Signed{}, errOfficialSource
	}
	req.Header.Set("User-Agent", "")
	req.Header.Set("Accept-Encoding", "identity")
	hc := *client
	hc.Jar = nil
	hc.CheckRedirect = noOfficialRedirect
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ota.Signed{}, ctx.Err()
		}
		if errors.Is(err, errOfficialSource) {
			return ota.Signed{}, errOfficialSource
		}
		return ota.Signed{}, ota.ErrUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		return ota.Signed{}, errOfficialMissing
	case http.StatusOK:
	default:
		return ota.Signed{}, ota.ErrUnavailable
	}
	if resp.ContentLength < 13 || resp.ContentLength > maxUpdateFile || resp.Uncompressed ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.Header.Get("Content-Range") != "" {
		return ota.Signed{}, ota.ErrInvalid
	}
	s, header, err := ota.ReadHeaderWithKey(resp.Body, product, key)
	if ctx.Err() != nil {
		return ota.Signed{}, ctx.Err()
	}
	if err != nil || s.Manifest.Rollback || int64(len(header))+s.Manifest.Size != resp.ContentLength {
		return ota.Signed{}, ota.ErrInvalid
	}
	dst, err := accept(s)
	if err != nil {
		return ota.Signed{}, err
	}
	if ctx.Err() != nil {
		return ota.Signed{}, ctx.Err()
	}
	if dst == nil {
		return s, nil
	}
	if progress != nil {
		progress(0, resp.ContentLength)
	}
	if ctx.Err() != nil {
		return ota.Signed{}, ctx.Err()
	}
	if n, err := dst.Write(header); err != nil || n != len(header) {
		return ota.Signed{}, ota.ErrUnavailable
	}
	h := sha256.New()
	body := io.MultiWriter(dst, h)
	var last int64
	done := int64(len(header))
	buf := make([]byte, 128<<10)
	for done < resp.ContentLength {
		if ctx.Err() != nil {
			return ota.Signed{}, ctx.Err()
		}
		n, err := resp.Body.Read(buf[:min(int64(len(buf)), resp.ContentLength-done)])
		if n > 0 {
			if _, e := body.Write(buf[:n]); e != nil {
				return ota.Signed{}, ota.ErrUnavailable
			}
			done += int64(n)
			if percent := done * 100 / resp.ContentLength; progress != nil && percent > last && done < resp.ContentLength {
				last = percent
				progress(done, resp.ContentLength)
			}
		}
		if err != nil && !(err == io.EOF && done == resp.ContentLength) {
			if ctx.Err() != nil {
				return ota.Signed{}, ctx.Err()
			}
			return ota.Signed{}, ota.ErrInvalid
		}
	}
	n, err := resp.Body.Read(buf[:1])
	if ctx.Err() != nil {
		return ota.Signed{}, ctx.Err()
	}
	if n != 0 || err != io.EOF || hex.EncodeToString(h.Sum(nil)) != s.Manifest.SHA256 {
		return ota.Signed{}, ota.ErrInvalid
	}
	if progress != nil {
		progress(done, done)
	}
	return s, nil
}

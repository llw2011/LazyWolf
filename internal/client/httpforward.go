package client

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func checkHTTPServices(forwards []Forward, services []netip.AddrPort) (map[netip.AddrPort]bool, error) {
	selected := make(map[netip.AddrPort]bool, len(services))
	if len(services) > MaxForwards {
		return nil, errors.New("client: too many HTTP services")
	}
	for _, target := range services {
		found := false
		for _, f := range forwards {
			if f.Proto != "tcp" || f.Target != target {
				continue
			}
			if !f.Listen.Addr().Is4() || !f.Listen.Addr().IsLoopback() {
				return nil, errors.New("client: HTTP services require loopback listeners")
			}
			found = true
		}
		if !found {
			return nil, errors.New("client: HTTP service has no TCP forward")
		}
		selected[target] = true
	}
	return selected, nil
}

// serveHTTPForward follows the server's per-flow proxy lifecycle: one local
// connection, one fixed virtual target, and tracked upstreams (including a
// hijacked WebSocket). Tunnel.Close cancels them all without a polling loop.
func (t *Tunnel) serveHTTPForward(fw *forwarder, incoming net.Conn) {
	local := &httpFlowConn{Conn: incoming, closed: make(chan struct{})}
	listener := &httpOneListener{conn: local}
	parent := t.ctx
	if fw.lifetime != nil {
		parent = fw.lifetime
	}
	ctx, cancel := context.WithCancel(parent)
	target, grant := t.access.resolve(fw.Target)
	if grant != nil {
		stop := context.AfterFunc(grant, cancel)
		defer stop()
	}
	upstreams := &httpClientUpstreams{tunnel: t, conns: make(map[*httpClientUpstream]struct{})}
	transport := &http.Transport{
		Proxy: nil, DisableCompression: true, ForceAttemptHTTP2: false,
		MaxConnsPerHost: 1, MaxIdleConns: 1, MaxIdleConnsPerHost: 1,
		IdleConnTimeout:        t.opt.HalfCloseTimeout,
		ResponseHeaderTimeout:  30 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(requestCtx context.Context, _, _ string) (net.Conn, error) {
			// No request-derived address or environment proxy can select a
			// destination. The only dial goes through this tunnel's netstack.
			dialCtx, endDial := context.WithTimeout(requestCtx, t.opt.DialTimeout)
			defer endDial()

			c, err := gonet.DialContextTCP(dialCtx, t.stack, tcpip.FullAddress{
				NIC: clientNIC, Addr: tcpip.AddrFrom4(target.Addr().As4()), Port: target.Port(),
			}, ipv4.ProtocolNumber)
			if err != nil {
				return nil, err
			}
			return upstreams.add(c)
		},
	}
	closeFlow := func() {
		local.Close()
		upstreams.close()
		transport.CloseIdleConnections()
	}
	stopOnCancel := context.AfterFunc(ctx, closeFlow)
	defer func() { cancel(); stopOnCancel(); closeFlow() }()
	virtualURL := &url.URL{Scheme: "http", Host: fw.Target.String()}
	cookieScope := httpCookieScope(t.profile, fw.Target)
	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // SSE and streamed responses must not wait for EOF.
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(virtualURL)
			for name := range p.Out.Header {
				if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") {
					p.Out.Header.Del(name)
				}
			}
			for _, name := range []string{"Forwarded", "X-Real-IP", "X-Original-URL", "X-Rewrite-URL"} {
				p.Out.Header.Del(name)
			}
			if p.In.Header.Get("Origin") != "" {
				p.Out.Header.Set("Origin", virtualURL.String())
			}
			if referer := p.In.Header.Get("Referer"); referer != "" {
				p.Out.Header.Set("Referer", mapHTTPAuthority(referer, fw.Listen, fw.Target))
			}
			// Browser cookies are scoped by host, not port. Never forward a
			// different loopback application's cookies to this service.
			p.Out.Header.Del("Cookie")
			var cookies []string
			for _, cookie := range p.In.Cookies() {
				if name, ok := unscopedCookieName(cookieScope, cookie.Name); ok {
					cookie.Name = name
					cookies = append(cookies, cookie.String())
				}
			}
			if len(cookies) > 0 {
				p.Out.Header.Set("Cookie", strings.Join(cookies, "; "))
			}
		},
		ModifyResponse: func(r *http.Response) error {
			// Clear-Site-Data's cookie scope includes other loopback ports;
			// it cannot be constrained to this service's cookie namespace.
			r.Header.Del("Clear-Site-Data")
			if location := r.Header.Get("Location"); location != "" {
				r.Header.Set("Location", mapHTTPAuthority(location, fw.Target, fw.Listen))
			}
			if cookies := r.Header.Values("Set-Cookie"); len(cookies) > 0 {
				r.Header.Del("Set-Cookie")
				for _, cookie := range cookies {
					if scoped, ok := scopedSetCookie(cookieScope, cookie, fw.Target.Addr().String(), fw.Listen.Addr().String()); ok {
						r.Header.Add("Set-Cookie", scoped)
					}
				}
			}
			return nil
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			if ctx.Err() == nil {
				fw.failed.Add(1)
				t.status.changed()
			}
			http.Error(w, "service unavailable", http.StatusBadGateway)
		},
	}
	var handlers sync.WaitGroup
	connDone := make(chan struct{})
	var connDoneOnce sync.Once
	server := &http.Server{
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: t.opt.HalfCloseTimeout, MaxHeaderBytes: 32 << 10,
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				connDoneOnce.Do(func() { close(connDone) })
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.Add(1)
			defer handlers.Done()
			if status := localHTTPRequestStatus(r, fw.Listen); status != 0 {
				http.Error(w, "request not allowed", status)
				return
			}
			proxy.ServeHTTP(w, r)
		}),
	}
	_ = server.Serve(listener)
	// ConnState synchronizes with the only connection's parser before Wait;
	// hijacked connections have already entered their registered handler.
	<-connDone
	cancel()
	upstreams.close()
	handlers.Wait()
}

func httpAuthorityMatches(authority string, address netip.AddrPort) bool {
	return authority == address.String() || address.Port() == 80 && authority == address.Addr().String()
}

func localHTTPRequestStatus(r *http.Request, listen netip.AddrPort) int {
	if r.Method == http.MethodConnect || r.URL.IsAbs() || r.URL.Host != "" || !strings.HasPrefix(r.RequestURI, "/") {
		return http.StatusBadRequest
	}
	if !httpAuthorityMatches(r.Host, listen) {
		return http.StatusMisdirectedRequest
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && (!strings.HasPrefix(origins[0], "http://") || !httpAuthorityMatches(strings.TrimPrefix(origins[0], "http://"), listen)) {
		return http.StatusForbidden
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) > 1 || len(sites) == 1 && sites[0] != "none" && sites[0] != "same-origin" && sites[0] != "same-site" {
		return http.StatusForbidden
	}
	if upgrade := r.Header.Get("Upgrade"); upgrade != "" && !strings.EqualFold(upgrade, "websocket") {
		return http.StatusBadRequest
	}
	return 0
}

// Only HTTP same-authority or protocol-relative URLs are mapped. Relative
// redirects already stay local. External URLs and HTTPS upgrades are retained.
func mapHTTPAuthority(raw string, from, to netip.AddrPort) string {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "") || !httpAuthorityMatches(u.Host, from) {
		return raw
	}
	u.Host = to.String()
	return u.String()
}

// Preserve all cookie attributes (including extensions) byte-for-byte except
// an exact Domain match. Never widen an unrelated cookie domain to loopback.
func mapCookieDomain(raw, from, to string) string {
	parts := strings.Split(raw, ";")
	for i := 1; i < len(parts); i++ {
		name, value, ok := strings.Cut(strings.TrimSpace(parts[i]), "=")
		if ok && strings.EqualFold(name, "Domain") && strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(value), "."), from) {
			parts[i] = " Domain=" + to
		}
	}
	return strings.Join(parts, ";")
}

// The scope is stable across ephemeral local ports, but distinct for each
// server, device and virtual service. It contains no key material or address.
func httpCookieScope(profile *Profile, target netip.AddrPort) string {
	digest := sha256.Sum256([]byte(profile.ServerPublicKey.String() + "\x00" + profile.Address.String() + "\x00" + target.String()))
	return "lw-" + hex.EncodeToString(digest[:16]) + "-"
}

func scopedCookieName(scope, name string) string {
	// Preserve browser-enforced __Host-/__Secure- restrictions.
	prefix := ""
	if strings.HasPrefix(name, "__Host-") {
		prefix = "__Host-"
	} else if strings.HasPrefix(name, "__Secure-") {
		prefix = "__Secure-"
	}
	return prefix + scope + base64.RawURLEncoding.EncodeToString([]byte(name))
}

func unscopedCookieName(scope, name string) (string, bool) {
	rest := name
	for _, prefix := range []string{"__Host-", "__Secure-"} {
		if strings.HasPrefix(rest, prefix) {
			rest = strings.TrimPrefix(rest, prefix)
			break
		}
	}
	encoded, ok := strings.CutPrefix(rest, scope)
	if !ok {
		return "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", false
	}
	original := string(decoded)
	if (&http.Cookie{Name: original, Value: "x"}).Valid() != nil || scopedCookieName(scope, original) != name {
		return "", false
	}
	return original, true
}

func scopedSetCookie(scope, raw, from, to string) (string, bool) {
	cookie, err := http.ParseSetCookie(raw)
	if err != nil {
		return "", false
	}
	// An ambiguous Domain list must not be widened into a local cookie.
	domains := 0
	for _, part := range strings.Split(raw, ";")[1:] {
		name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
		if strings.EqualFold(name, "Domain") {
			domains++
		}
	}
	if domains > 1 {
		return "", false
	}
	// Namespace every valid cookie name, even with an unrelated Domain, so
	// browser-specific domain normalization cannot overwrite another local
	// application's cookie. Only an exact VIP Domain is mapped to loopback.
	separator := strings.IndexByte(raw, '=')
	if separator < 0 {
		return "", false
	}
	return scopedCookieName(scope, cookie.Name) + mapCookieDomain(raw[separator:], from, to), true
}

type httpFlowConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *httpFlowConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

type httpOneListener struct {
	conn     *httpFlowConn
	accepted bool
}

func (l *httpOneListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.conn.closed
	return nil, net.ErrClosed
}
func (l *httpOneListener) Close() error   { return l.conn.Close() }
func (l *httpOneListener) Addr() net.Addr { return l.conn.LocalAddr() }

type httpClientUpstreams struct {
	mu     sync.Mutex
	tunnel *Tunnel
	conns  map[*httpClientUpstream]struct{}
	closed bool
}

type httpClientUpstream struct {
	net.Conn
	owner *httpClientUpstreams
	once  sync.Once
}

func (u *httpClientUpstreams) add(c net.Conn) (net.Conn, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed || !u.tunnel.track(c) {
		c.Close()
		return nil, net.ErrClosed
	}
	tracked := &httpClientUpstream{Conn: c, owner: u}
	u.conns[tracked] = struct{}{}
	return tracked, nil
}

func (c *httpClientUpstream) Close() error {
	c.once.Do(func() {
		c.owner.mu.Lock()
		delete(c.owner.conns, c)
		c.owner.mu.Unlock()
		c.owner.tunnel.untrack(c.Conn)
	})
	return nil
}

func (u *httpClientUpstreams) close() {
	u.mu.Lock()
	u.closed = true
	connections := make([]*httpClientUpstream, 0, len(u.conns))
	for c := range u.conns {
		connections = append(connections, c)
	}
	u.mu.Unlock()
	for _, c := range connections {
		c.Close()
	}
}

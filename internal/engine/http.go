package engine

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"lazywolf/internal/store"
)

// HTTP compatibility is opt-in per service. It is an HTTP/1 reverse
// proxy, never protocol sniffing on the default byte-preserving TCP path.
// A separate server and transport belong to each authorized tunnel flow:
// grant revocation closes the client, current upstreams (including a
// hijacked WebSocket), idle upstreams, and all in-flight request contexts.
func (e *Engine) handleHTTP(r *tcp.ForwarderRequest, t target) {
	id := r.ID()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	e.setTCPKeepAlive(ep)
	raw := gonet.NewTCPConn(&wq, ep)
	in := &httpCountConn{Conn: raw}
	ln := newHTTPFlowListener(in)
	ctx, cancel := context.WithCancel(e.ctx)
	upstreams := &httpUpstreams{conns: make(map[*httpTrackedConn]struct{})}
	transport := &http.Transport{
		Proxy: nil, DisableCompression: true, ForceAttemptHTTP2: false,
		MaxConnsPerHost: 1, MaxIdleConns: 1, MaxIdleConnsPerHost: 1,
		IdleConnTimeout:       e.cfg.HalfCloseTimeout,
		ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(requestCtx context.Context, _, _ string) (net.Conn, error) {
			// No request-derived URL, proxy environment, or network can
			// choose a different target. dialTCP retains the local fallback.
			if requestCtx.Err() != nil {
				return nil, requestCtx.Err()
			}
			c, _, dialErr := e.dialTCPContext(requestCtx, t)
			if dialErr != nil {
				if requestCtx.Err() == nil && e.ctx.Err() == nil {
					e.emitAudit(AuditEvent{Kind: AuditDialFailed, DeviceID: t.devID, ServiceID: t.svcID, Protocol: AuditHTTP})
				}
				return nil, dialErr
			}
			return upstreams.add(c)
		},
	}
	closeFlow := func(abort bool) {
		cancel()
		if abort {
			ep.Abort()
		}
		in.Close()
		ln.Close()
		upstreams.close()
		transport.CloseIdleConnections()
	}
	kill := func() { closeFlow(true) }
	f := e.newFlow(id, store.TCP, t, kill)
	if !e.register(f) {
		return
	}
	defer e.flows.remove(f)
	defer closeFlow(false) // normal HTTP close must flush its queued response before FIN
	defer func() {
		e.emitFlowEnd(f, in.read.Load(), in.written.Load())
		e.cfg.logf("engine: close http %q -> %q after %s, %d B up / %d B down%s", t.devName, t.svcName,
			time.Since(f.start).Round(time.Millisecond), in.read.Load(), in.written.Load(), killedNote(f))
	}()
	e.cfg.logf("engine: open http %q %s -> %q via %s", t.devName, f.src, t.svcName, t.dial)

	upstreamURL := &url.URL{Scheme: "http", Host: t.dial}
	virtualAuthority := netip.AddrPortFrom(f.dst, f.port).String()
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		ModifyResponse: func(response *http.Response) error {
			return rewriteHTTPResponseHeaders(response.Header, upstreamURL.Host, virtualAuthority, f.dst.String())
		},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(upstreamURL)
			// Rewrite clears the standard forwarding headers; also remove
			// common nonstandard identity hints rather than trusting callers.
			for name := range p.Out.Header {
				if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") {
					p.Out.Header.Del(name)
				}
			}
			p.Out.Header.Del("X-Real-IP")
			p.Out.Header.Del("X-Original-URL")
			p.Out.Header.Del("X-Rewrite-URL")
			if p.In.Header.Get("Origin") != "" {
				p.Out.Header.Set("Origin", upstreamURL.String())
			}
			if values := p.In.Header.Values("Referer"); len(values) == 1 {
				p.Out.Header.Set("Referer", rewriteHTTPOriginURL(values[0], virtualAuthority, upstreamURL.Host))
			}
			if site := p.In.Header.Get("Sec-Fetch-Site"); site != "" {
				p.Out.Header.Set("Sec-Fetch-Site", site)
			}
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		},
	}
	var handlers sync.WaitGroup
	connDone := make(chan struct{})
	var connDoneOnce sync.Once
	server := &http.Server{
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: e.cfg.HalfCloseTimeout, MaxHeaderBytes: 32 << 10,
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				connDoneOnce.Do(func() { close(connDone) })
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			handlers.Add(1)
			defer handlers.Done()
			if f.killed.Load() || !f.stillAllowed(e.snap.Load()) {
				e.emitAudit(AuditEvent{Kind: AuditAccessDenied, DeviceID: f.dev, ServiceID: f.svc, Protocol: AuditHTTP})
				http.Error(w, "access revoked", http.StatusForbidden)
				return
			}
			if code := httpRequestStatus(req, f.dst, f.port); code != 0 {
				e.emitAudit(AuditEvent{Kind: AuditAccessDenied, DeviceID: f.dev, ServiceID: f.svc, Protocol: AuditHTTP})
				http.Error(w, "request not allowed", code)
				return
			}
			proxy.ServeHTTP(w, req)
		}),
	}
	_ = server.Serve(ln)
	// The one connection is always accepted, even if revoked just before
	// Serve. ConnState then joins its parser goroutine. Hijack is reported
	// only inside an active handler, which is joined separately below.
	<-connDone
	cancel()
	upstreams.close()
	handlers.Wait()
}

// Only the assigned virtual HTTP authority is accepted. The no-port
// spelling is equivalent to :80; other numeric ports must be explicit.
func httpAuthority(value string, vip netip.Addr, port uint16) bool {
	return value == netip.AddrPortFrom(vip, port).String() || port == 80 && value == vip.String()
}

func httpRequestStatus(r *http.Request, vip netip.Addr, port uint16) int {
	if r.Method == http.MethodConnect || r.URL.IsAbs() || r.URL.Host != "" || !strings.HasPrefix(r.RequestURI, "/") {
		return http.StatusBadRequest
	}
	if !httpAuthority(r.Host, vip, port) {
		return http.StatusMisdirectedRequest
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && (origins[0] == "" || !strings.HasPrefix(origins[0], "http://") || !httpAuthority(strings.TrimPrefix(origins[0], "http://"), vip, port)) {
		return http.StatusForbidden
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) > 1 {
		return http.StatusForbidden
	}
	if len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "same-site" && sites[0] != "none" {
		return http.StatusForbidden
	}
	if upgrade := r.Header.Get("Upgrade"); upgrade != "" && !strings.EqualFold(upgrade, "websocket") {
		return http.StatusBadRequest
	}
	return 0
}

type httpCountConn struct {
	net.Conn
	read, written atomic.Int64
	closed        chan struct{}
	closeOnce     sync.Once
}

func (c *httpCountConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}
func (c *httpCountConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}
func (c *httpCountConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { close(c.closed) })
	return err
}

type httpFlowListener struct {
	conn     *httpCountConn
	accepted bool // Accept is called serially by http.Server.Serve.
}

func newHTTPFlowListener(c *httpCountConn) *httpFlowListener {
	c.closed = make(chan struct{})
	return &httpFlowListener{conn: c}
}
func (l *httpFlowListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.conn.closed
	return nil, net.ErrClosed
}
func (l *httpFlowListener) Close() error   { return l.conn.Close() }
func (l *httpFlowListener) Addr() net.Addr { return l.conn.LocalAddr() }

// Per-flow upstream tracking also covers upgraded connections, which an
// http.Transport no longer owns after returning a 101 response.
type httpUpstreams struct {
	mu     sync.Mutex
	conns  map[*httpTrackedConn]struct{}
	closed bool
}
type httpTrackedConn struct {
	net.Conn
	owner *httpUpstreams
}

func (u *httpUpstreams) add(c net.Conn) (net.Conn, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		c.Close()
		return nil, net.ErrClosed
	}
	tc := &httpTrackedConn{Conn: c, owner: u}
	u.conns[tc] = struct{}{}
	return tc, nil
}
func (c *httpTrackedConn) Close() error {
	err := c.Conn.Close()
	c.owner.mu.Lock()
	delete(c.owner.conns, c)
	c.owner.mu.Unlock()
	return err
}
func (u *httpUpstreams) close() {
	u.mu.Lock()
	u.closed = true
	for c := range u.conns {
		c.Conn.Close()
		delete(u.conns, c)
	}
	u.mu.Unlock()
}

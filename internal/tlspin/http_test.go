package tlspin

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pinnedServer is an HTTPS server that counts requests and new
// connections; /redirect answers 302 to /target.
func pinnedServer(t *testing.T) (srv *httptest.Server, pin Pin, reqs, conns *atomic.Int32) {
	t.Helper()
	reqs, conns = new(atomic.Int32), new(atomic.Int32)
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		w.Header().Set("X-Accept-Encoding", r.Header.Get("Accept-Encoding"))
		io.WriteString(w, r.Proto)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.EnableHTTP2 = true // offered by the server, refused by the client
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, Of(srv.Certificate()), reqs, conns
}

func get(t *testing.T, hc *http.Client, url string) (*http.Response, string, error) {
	t.Helper()
	resp, err := hc.Get(url)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

func TestHTTPTransportConfig(t *testing.T) {
	pin, _ := Parse(vectorPin)
	cfg := TLSConfig(pin)
	if cfg.ClientSessionCache != nil || !cfg.InsecureSkipVerify || cfg.MinVersion != tls.VersionTLS12 ||
		cfg.VerifyConnection == nil || cfg.VerifyPeerCertificate == nil {
		t.Fatalf("TLS config %+v", cfg)
	}
	for _, keep := range []bool{false, true} {
		tr, err := HTTPTransport(pin, HTTPOptions{KeepAlive: keep, Timeout: 7 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if tr.Proxy != nil || tr.TLSClientConfig != nil || tr.DialTLSContext == nil || tr.DisableKeepAlives == keep ||
			!tr.DisableCompression || tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 || tr.ForceAttemptHTTP2 ||
			tr.MaxResponseHeaderBytes != DefaultMaxHeaderBytes || tr.ResponseHeaderTimeout != 7*time.Second {
			t.Fatalf("keep-alive %v: transport %+v", keep, tr)
		}
		if _, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:1"); !errors.Is(err, ErrPlain) {
			t.Fatalf("plain dial: %v", err)
		}
	}
	hc, err := HTTPClient(pin, HTTPOptions{Timeout: time.Second, MaxHeaderBytes: 1234})
	if err != nil || hc.Timeout != time.Second || hc.CheckRedirect == nil || hc.Transport.(*http.Transport).MaxResponseHeaderBytes != 1234 {
		t.Fatalf("client %+v %v", hc, err)
	}
}

// A zero pin, or a configuration without the pin checks or with a session
// cache, never connects.
func TestHTTPNoPin(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	if _, err := HTTPTransport(Pin{}, HTTPOptions{}); !errors.Is(err, ErrNoPin) {
		t.Fatalf("transport: %v", err)
	}
	if _, err := HTTPClient(Pin{}, HTTPOptions{}); !errors.Is(err, ErrNoPin) {
		t.Fatalf("client: %v", err)
	}
	pin, _ := Parse(vectorPin)
	addr := ln.Addr().String()
	d := &net.Dialer{}
	noCheck := TLSConfig(pin)
	noCheck.VerifyConnection = nil
	cached := TLSConfig(pin)
	cached.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	for name, c := range map[string]struct {
		cfg *tls.Config
		pin Pin
	}{
		"zero pin":         {TLSConfig(Pin{}), Pin{}},
		"no connection":    {noCheck, pin},
		"no peer check":    {&tls.Config{VerifyConnection: VerifyConnection(pin)}, pin},
		"session cache":    {cached, pin},
		"zero pin, config": {TLSConfig(pin), Pin{}},
	} {
		if _, err := dial(context.Background(), d.DialContext, c.cfg, c.pin, time.Second, "tcp", addr); !errors.Is(err, ErrNoPin) {
			t.Errorf("%s: %v", name, err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("%d connections without a usable pin", n)
	}
}

func TestHTTPClientPinned(t *testing.T) {
	srv, pin, reqs, conns := pinnedServer(t)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1") // must be ignored
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	hc, err := HTTPClient(pin, HTTPOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	resp, body, err := get(t, hc, srv.URL+"/")
	if err != nil || resp.StatusCode != 200 || body != "HTTP/1.1" || resp.Header.Get("X-Accept-Encoding") != "" {
		t.Fatalf("pinned GET: %v %q %v", resp, body, err)
	}
	// Redirects are returned, not followed.
	resp, _, err = get(t, hc, srv.URL+"/redirect")
	if err != nil || resp.StatusCode != http.StatusFound || reqs.Load() != 2 {
		t.Fatalf("redirect: %v %v (%d requests)", resp, err, reqs.Load())
	}
	// Plain http:// to the same host is refused before any connection.
	n := conns.Load()
	if _, _, err := get(t, hc, "http://"+strings.TrimPrefix(srv.URL, "https://")+"/"); !errors.Is(err, ErrPlain) {
		t.Fatalf("plain http: %v", err)
	}
	// A different key is refused during the handshake: no request.
	other, _ := Parse(vectorPin)
	bad, _ := HTTPClient(other, HTTPOptions{Timeout: 5 * time.Second})
	if _, _, err := get(t, bad, srv.URL+"/"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("wrong pin: %v", err)
	}
	if reqs.Load() != 2 || conns.Load() != n+1 {
		t.Fatalf("refused connections reached the server: %d requests, %d connections", reqs.Load(), conns.Load()-n)
	}
}

// A server that accepts TCP and never speaks TLS is cut off by the
// handshake bound even with no client timeout and a background context
// (DialTLSContext bypasses Transport.TLSHandshakeTimeout).
func TestHTTPHandshakeTimeout(t *testing.T) {
	if got := (HTTPOptions{}).handshakeTimeout(); got != DefaultHandshakeTimeout {
		t.Fatalf("zero handshake timeout means %v, want the default", got)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var held []net.Conn
	var mu sync.Mutex
	defer func() {
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c) // silent: never reads or writes
			mu.Unlock()
		}
	}()
	pin, _ := Parse(vectorPin)
	const bound = 300 * time.Millisecond
	hc, err := HTTPClient(pin, HTTPOptions{Timeout: 0, HandshakeTimeout: bound})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://"+ln.Addr().String()+"/", nil)
	start := time.Now()
	resp, err := hc.Do(req)
	took := time.Since(start)
	if err == nil {
		resp.Body.Close()
		t.Fatal("silent server answered")
	}
	var ne net.Error
	if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &ne) || !ne.Timeout() || !strings.Contains(err.Error(), "TLS handshake") {
		t.Fatalf("want a handshake timeout, got %v", err)
	}
	if took < bound || took > bound+5*time.Second {
		t.Fatalf("handshake gave up after %v, bound %v", took, bound)
	}
	// A caller deadline shorter than the bound still wins, unchanged.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	slow, _ := HTTPClient(pin, HTTPOptions{HandshakeTimeout: time.Minute})
	req, _ = http.NewRequestWithContext(ctx, "GET", "https://"+ln.Addr().String()+"/", nil)
	if _, err := slow.Do(req); err == nil || strings.Contains(err.Error(), "timed out after") {
		t.Fatalf("caller deadline: %v", err)
	}
}

func TestHTTPKeepAlive(t *testing.T) {
	for _, keep := range []bool{false, true} {
		srv, pin, _, conns := pinnedServer(t)
		hc, err := HTTPClient(pin, HTTPOptions{KeepAlive: keep, Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if _, _, err := get(t, hc, srv.URL+"/"); err != nil {
				t.Fatal(err)
			}
		}
		want := int32(3)
		if keep {
			want = 1
		}
		if n := conns.Load(); n != want {
			t.Errorf("keep-alive %v: %d connections, want %d", keep, n, want)
		}
	}
}

// Even if a session cache were added to the config, a resumed session
// with a wrong pin is refused (VerifyConnection runs on resumption;
// VerifyPeerCertificate does not).
func TestTLSConfigResumedSessionChecked(t *testing.T) {
	srv, pin, _, _ := pinnedServer(t)
	addr := strings.TrimPrefix(srv.URL, "https://")
	cache := tls.NewLRUClientSessionCache(4)
	try := func(pin Pin) (resumed bool, err error) {
		cfg := TLSConfig(pin)
		cfg.ClientSessionCache = cache
		inner := cfg.VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			resumed = cs.DidResume
			return inner(cs)
		}
		c, err := tls.Dial("tcp", addr, cfg)
		if err != nil {
			return resumed, err
		}
		defer c.Close()
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		_, _ = io.ReadAll(c) // the TLS 1.3 ticket arrives after the handshake
		return resumed, nil
	}
	if _, err := try(pin); err != nil {
		t.Fatal(err)
	}
	other, _ := Parse(vectorPin)
	resumed, err := try(other)
	if !resumed {
		t.Fatal("second handshake did not resume: the test does not exercise resumption")
	}
	if !errors.Is(err, ErrMismatch) {
		t.Fatalf("resumed session with a wrong pin: %v", err)
	}
}

package engine

import (
	"bufio"
	"bytes"

	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"

	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/store"
)

func httpRig(t *testing.T, handler http.Handler, opts ...func(*Config)) (*rig, string) {
	t.Helper()
	backend := httptest.NewServer(handler)
	t.Cleanup(backend.Close)
	addr := backend.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	var targetPort uint16
	fmt.Sscan(port, &targetPort)
	r := newRig(t, opts...)
	r.src.update(func(v *store.EngineView) {
		for i := range v.Services {
			if v.Services[i].ID == svcEcho {
				v.Services[i].HTTPCompat = true
				v.Services[i].TargetPort = targetPort
			}
		}
	})
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	return r, addr
}

func httpConn(t *testing.T, r *rig) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := r.dial(8080, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c, bufio.NewReader(c)
}

func readHTTP(t *testing.T, br *bufio.Reader) *http.Response {
	t.Helper()
	response, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestHTTPCompatKeepAliveAndHeaders(t *testing.T) {
	var upstreamRequests atomic.Int32
	var firstRemote string
	r, target := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n := upstreamRequests.Add(1)
		if n == 1 {
			firstRemote = req.RemoteAddr
		} else if firstRemote != req.RemoteAddr {
			t.Error("upstream keep-alive was not reused")
		}
		for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Prefix", "X-Real-IP", "X-Original-URL", "X-Rewrite-URL"} {
			if req.Header.Get(name) != "" {
				t.Errorf("spoofed %s was forwarded", name)
			}
		}
		fmt.Fprintf(w, "%s|%s|%s|%s|%s|%s", req.Host, req.Header.Get("Origin"), req.Header.Get("Cookie"), req.Header.Get("Authorization"), req.Header.Get("Sec-Fetch-Site"), req.URL.RequestURI())
	}))
	c, br := httpConn(t, r)
	for i := 0; i < 2; i++ {
		fmt.Fprint(c, "GET /api/check?q=one%20two HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nOrigin: http://10.66.67.1:8080\r\nCookie: fixture=session\r\nAuthorization: Bearer fixture\r\nSec-Fetch-Site: same-origin\r\nForwarded: for=evil\r\nX-Forwarded-For: evil\r\nX-Forwarded-Host: evil\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Prefix: /evil\r\nX-Real-IP: evil\r\nX-Original-URL: /evil\r\nX-Rewrite-URL: /evil\r\n\r\n")
		resp := readHTTP(t, br)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := target + "|http://" + target + "|fixture=session|Bearer fixture|same-origin|/api/check?q=one%20two"
		if err != nil || resp.StatusCode != 200 || string(body) != want {
			t.Fatalf("translated response: code %d body %q err %v", resp.StatusCode, body, err)
		}
	}
	if upstreamRequests.Load() != 2 {
		t.Fatal("requests not forwarded exactly once")
	}
}

func TestHTTPCompatCompleteResponseOnClose(t *testing.T) {
	want := bytes.Repeat([]byte("complete-response\n"), 16384)
	r, _ := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(want)))
		w.Write(want)
	}))
	c, br := httpConn(t, r)
	fmt.Fprint(c, "GET /large HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nConnection: close\r\n\r\n")
	resp := readHTTP(t, br)
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("normal close truncated response: %d/%d bytes, %v", len(got), len(want), err)
	}
}

func TestHTTPCompatRejectsBeforeUpstream(t *testing.T) {
	var count atomic.Int32
	r, _ := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { count.Add(1); w.WriteHeader(204) }))
	for _, test := range []struct {
		name, request string
		code          int
	}{
		{"unknown host", "GET / HTTP/1.1\r\nHost: evil.invalid\r\n\r\n", 421},
		{"wrong port", "GET / HTTP/1.1\r\nHost: 10.66.67.1:80\r\n\r\n", 421},
		{"null origin", "GET / HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nOrigin: null\r\n\r\n", 403},
		{"cross origin", "POST / HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nOrigin: http://evil.invalid\r\nContent-Length: 0\r\n\r\n", 403},
		{"duplicate origin", "GET / HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nOrigin: http://10.66.67.1:8080\r\nOrigin: http://10.66.67.1:8080\r\n\r\n", 403},
		{"cross site", "GET / HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nSec-Fetch-Site: cross-site\r\n\r\n", 403},
		{"absolute URL", "GET http://evil.invalid/ HTTP/1.1\r\nHost: 10.66.67.1:8080\r\n\r\n", 400},
		{"CONNECT", "CONNECT evil.invalid:443 HTTP/1.1\r\nHost: evil.invalid:443\r\n\r\n", 400},
		{"other upgrade", "GET / HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n", 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, br := httpConn(t, r)
			fmt.Fprint(c, test.request)
			resp := readHTTP(t, br)
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			c.Close()
			if resp.StatusCode != test.code {
				t.Fatalf("status %d want %d", resp.StatusCode, test.code)
			}
		})
	}
	if count.Load() != 0 {
		t.Fatalf("rejected requests reached upstream: %d", count.Load())
	}
}

func TestHTTPAuthorityDefaultPort(t *testing.T) {
	ip := netip.MustParseAddr("10.66.67.1")
	for _, value := range []string{"10.66.67.1", "10.66.67.1:80"} {
		if !httpAuthority(value, ip, 80) {
			t.Errorf("canonical HTTP authority refused: %s", value)
		}
	}
	for _, value := range []string{"10.66.67.1:080", "10.66.67.1.", "user@10.66.67.1", "10.66.67.1/", "10.66.67.1:443"} {
		if httpAuthority(value, ip, 80) {
			t.Errorf("unexpected authority accepted: %s", value)
		}
	}
}

func TestHTTPCompatStreamingRevocation(t *testing.T) {
	backendDone := make(chan struct{})
	r, _ := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		defer close(backendDone)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: ready\n\n")
		w.(http.Flusher).Flush()
		<-req.Context().Done()
	}))
	c, br := httpConn(t, r)
	fmt.Fprint(c, "GET /events HTTP/1.1\r\nHost: 10.66.67.1:8080\r\n\r\n")
	resp := readHTTP(t, br)
	defer resp.Body.Close()
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || line != "data: ready\n" {
		t.Fatalf("stream not flushed: %q %v", line, err)
	}
	r.src.revokeGrant("dev1", svcEcho)
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-backendDone:
	case <-time.After(3 * time.Second):
		t.Fatal("revocation did not cancel streaming upstream")
	}
	if r.eng.FlowCount("dev1") != 0 {
		t.Fatal("revoked flow remains registered")
	}
}

func TestHTTPCompatWebSocketRevocation(t *testing.T) {
	backendDone := make(chan struct{})
	r, _ := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		defer close(backendDone)
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		io.Copy(conn, rw)
	}))
	c, br := httpConn(t, r)
	fmt.Fprint(c, "GET /socket HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nOrigin: http://10.66.67.1:8080\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	resp := readHTTP(t, br)
	if resp.StatusCode != 101 {
		t.Fatalf("upgrade returned %d", resp.StatusCode)
	}
	// The HTTP adapter must be transparent after the accepted upgrade.
	frame := []byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2}
	c.Write(frame)
	got := make([]byte, len(frame))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != string(frame) {
		t.Fatalf("upgraded data: %v", err)
	}
	r.src.revokeGrant("dev1", svcEcho)
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-backendDone:
	case <-time.After(3 * time.Second):
		t.Fatal("revocation did not close upgraded upstream")
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("upgraded client remains open")
	}
}

func TestHTTPCompatSilentPeerLossReleasesActiveFlow(t *testing.T) {
	for _, mode := range []string{"slow-body", "sse", "websocket"} {
		t.Run(mode, func(t *testing.T) {
			backendReady := make(chan struct{})
			backendDone := make(chan struct{})
			r, _ := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				defer close(backendDone)
				switch mode {
				case "slow-body":
					if _, err := io.ReadFull(req.Body, make([]byte, 1)); err != nil {
						t.Error(err)
						return
					}
					close(backendReady)
					io.Copy(io.Discard, req.Body)
				case "sse":
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprint(w, "data: ready\n\n")
					w.(http.Flusher).Flush()
					close(backendReady)
					<-req.Context().Done()
				case "websocket":
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
					rw.Flush()
					close(backendReady)
					io.Copy(io.Discard, rw)
				}
			}), func(cfg *Config) {
				// Keep the default nine-probe budget longer than the client's
				// 500 ms out-of-window ACK rate limit (keepalive uses such ACKs).
				cfg.TCPKeepAlive = 100 * time.Millisecond
				cfg.HalfCloseTimeout = 20 * time.Millisecond
				cfg.MaxFlowsPerDevice = 1
			})
			c, br := httpConn(t, r)
			switch mode {
			case "slow-body":
				fmt.Fprint(c, "POST /upload HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nContent-Length: 100\r\n\r\nx")
			case "sse":
				fmt.Fprint(c, "GET /events HTTP/1.1\r\nHost: 10.66.67.1:8080\r\n\r\n")
				response := readHTTP(t, br)
				defer response.Body.Close()
				if line, err := bufio.NewReader(response.Body).ReadString('\n'); err != nil || line != "data: ready\n" {
					t.Fatalf("stream not ready: %q, %v", line, err)
				}
			case "websocket":
				fmt.Fprint(c, "GET /socket HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				if response := readHTTP(t, br); response.StatusCode != 101 {
					t.Fatalf("upgrade: %d", response.StatusCode)
				}
			}
			select {
			case <-backendReady:
			case <-time.After(3 * time.Second):
				t.Fatal("backend did not receive active request")
			}
			// A healthy but quiet TCP peer still acknowledges probes. Keepalive
			// must not impose an application idle timeout on uploads or streams.
			select {
			case <-backendDone:
				t.Fatal("healthy quiet request was closed")
			case <-time.After(1200 * time.Millisecond):
			}
			if r.eng.FlowCount("dev1") != 1 {
				t.Fatal("active request lost its flow")
			}
			// Down closes only the client's WireGuard transport, leaving its
			// TCP socket open: no FIN, RST, grant change or HTTP timeout helps.
			if err := r.client.Down(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-backendDone:
			case <-time.After(3 * time.Second):
				t.Fatal("silent peer loss left the upstream request active")
			}
			deadline := time.Now().Add(time.Second)
			for r.eng.FlowCount("dev1") != 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if r.eng.FlowCount("dev1") != 0 {
				t.Fatal("silent peer loss exhausted the device flow slot")
			}
		})
	}
}

func TestHTTPModeChangeClosesFlowAndRestoresRawTCP(t *testing.T) {
	r, _ := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	c, br := httpConn(t, r)
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: 10.66.67.1:8080\r\n\r\n")
	resp := readHTTP(t, br)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	r.src.update(func(v *store.EngineView) {
		for i := range v.Services {
			if v.Services[i].ID == svcEcho {
				v.Services[i].HTTPCompat = false
			}
		}
	})
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("mode change left existing HTTP flow open")
	}
	// The disabled mode must preserve even an unknown Host literally.
	var received atomic.Bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		received.Store(req.Host == "unchanged.example")
		fmt.Fprint(w, "raw")
	}))
	defer backend.Close()
	port := uint16(backend.Listener.Addr().(*net.TCPAddr).Port)
	r.src.update(func(v *store.EngineView) {
		for i := range v.Services {
			if v.Services[i].ID == svcEcho {
				v.Services[i].TargetPort = port
			}
		}
	})
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	c2, br2 := httpConn(t, r)
	fmt.Fprint(c2, "GET / HTTP/1.1\r\nHost: unchanged.example\r\nConnection: close\r\n\r\n")
	resp2 := readHTTP(t, br2)
	io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	if !received.Load() {
		t.Fatal("default TCP path rewrote HTTP bytes")
	}
}

func TestHTTPUpstreamCancellationBeforeDial(t *testing.T) {
	u := &httpUpstreams{conns: map[*httpTrackedConn]struct{}{}}
	u.close()
	a, b := net.Pipe()
	defer b.Close()
	if _, err := u.add(a); err == nil {
		t.Fatal("late dial survived closed flow")
	}
	b.SetDeadline(time.Now().Add(time.Second))
	if _, err := b.Write([]byte("closed")); err == nil {
		t.Fatal("late connection still open")
	}
}

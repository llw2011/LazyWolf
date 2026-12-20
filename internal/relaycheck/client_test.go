package relaycheck

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func loopback(t *testing.T) net.Listener {
	t.Helper()
	lc := net.ListenConfig{Control: ExclusiveSocket}
	l, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestCheckLoopbackHTTPS(t *testing.T) {
	for _, tc := range []struct {
		name            string
		control, device uint16
		want            string
	}{
		{"both", controlPort, devicePort, "ok"},
		{"control only", controlPort, 0, "control"},
		{"device only", 0, devicePort, "device"},
		{"neither", 0, 0, "blocked"},
		{"swapped", devicePort, controlPort, "misrouted"},
		{"control to device only", devicePort, 0, "misrouted"},
		{"device to control only", 0, controlPort, "misrouted"},
		{"both to control", controlPort, controlPort, "misrouted"},
		{"both to device", devicePort, devicePort, "misrouted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listeners := map[uint16]net.Listener{controlPort: loopback(t), devicePort: loopback(t)}
			var control, device atomic.Int32
			h := NewHandler().(*handler)
			h.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				var target uint16
				switch addr {
				case "8.8.8.8:39743":
					control.Add(1)
					target = tc.control
				case "8.8.8.8:39744":
					device.Add(1)
					target = tc.device
				default:
					t.Error("unexpected callback target")
				}
				if network != "tcp4" {
					t.Error("unexpected network")
				}
				if target == 0 {
					return nil, errors.New("simulated closed port")
				}
				// Never dial a public address: route to the isolated test socket.
				return (&net.Dialer{}).DialContext(ctx, "tcp4", listeners[target].Addr().String())
			}
			proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.RequestURI != "/lazywolf/home/reach" || r.Header.Get(peerHeader) != "" ||
					r.UserAgent() != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" {
					t.Error("unexpected client request metadata")
				}
				r.Host, r.RequestURI = "lw-reach.local", "/check"
				r.Header.Set(peerHeader, testPeer.String())
				r.Header.Set("X-Forwarded-For", "192.0.2.1")
				h.ServeHTTP(w, r)
			})
			s := &httptest.Server{Listener: loopback(t), Config: &http.Server{Handler: proxy}}
			s.StartTLS()
			defer s.Close()
			tr := s.Client().Transport.(*http.Transport)
			tr.DisableCompression = true
			got := check(t.Context(), tr, s.URL+"/lazywolf/home/reach", testPeer, nil,
				func(_ context.Context, port uint16) (net.Listener, error) { return listeners[port], nil })
			if got != tc.want || control.Load() != 1 || device.Load() != 1 {
				t.Fatalf("got %q, want %q, dials %d,%d", got, tc.want, control.Load(), device.Load())
			}
			for _, l := range listeners {
				if l.Close() == nil {
					t.Error("listener still open")
				}
			}
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMisroutedRequiresAuthenticatedChallengeAndResult(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"wrong port", "misrouted"},
		{"scan", "blocked"},
		{"stale challenge", "blocked"},
		{"bad result signature", "unknown"},
		{"inconsistent result", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listeners := map[uint16]net.Listener{controlPort: loopback(t), devicePort: loopback(t)}
			tr := roundTrip(func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				var key secret
				if _, err := io.ReadFull(req.Body, key[:]); err != nil {
					t.Fatal(err)
				}
				c, err := (&net.Dialer{}).DialContext(req.Context(), "tcp4", listeners[controlPort].Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer boundConn(req.Context(), c)()
				challenge := key.challenge(devicePort)
				switch tc.name {
				case "scan":
					clear(challenge)
				case "stale challenge":
					var old secret
					challenge = old.challenge(devicePort)
				}
				if _, err := c.Write(challenge); err != nil {
					t.Fatal(err)
				}
				var answer [1]byte
				if n, err := c.Read(answer[:]); n != 0 || err != io.EOF {
					t.Fatalf("expected close without an answer, got %d bytes, err=%v", n, err)
				}
				reply := []byte{0}
				if tc.name == "inconsistent result" {
					reply[0] = 1
				}
				reply = append(reply, key.mac("result", 0, reply)...)
				if tc.name == "bad result signature" {
					reply[1] ^= 1
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {mediaType}},
					Body: io.NopCloser(bytes.NewReader(reply))}, nil
			})
			got := check(t.Context(), tr, "https://site.example/check", testPeer, nil,
				func(_ context.Context, port uint16) (net.Listener, error) { return listeners[port], nil })
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// In-memory listeners keep the preparation deadline tests entirely on
// synctest's virtual clock. The TLS integration test uses real loopback.
type waitingPort struct {
	closed chan struct{}
	accept atomic.Bool
}

func (p *waitingPort) Accept() (net.Conn, error) {
	p.accept.Store(true)
	<-p.closed
	return nil, net.ErrClosed
}

func (p *waitingPort) Close() error {
	close(p.closed)
	return nil
}

func (p *waitingPort) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func TestCheckWhenReady(t *testing.T) {
	for _, tc := range []struct {
		action, want string
		posts        int
	}{
		{"continue", "blocked", 1},
		{"cancelled", "cancelled", 0},
		{"expired", "expired", 0},
		{"firewall", "firewall", 0},
		{"unknown", "unknown", 0},
		{"ok", "unknown", 0},
		{"timeout", "expired", 0},
		{"close installer", "cancelled", 0},
	} {
		t.Run(tc.action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				ports := make(map[uint16]*waitingPort)
				listen := func(_ context.Context, port uint16) (net.Listener, error) {
					if ports[port] != nil {
						t.Fatal("a listener was reopened")
					}
					p := &waitingPort{closed: make(chan struct{})}
					ports[port] = p
					return p, nil
				}
				var posts atomic.Int32
				ready := func(wait context.Context) string {
					deadline, ok := wait.Deadline()
					if !ok || time.Until(deadline) != 90*time.Second || ports[controlPort] == nil || ports[devicePort] == nil {
						t.Error("not prepared or missing preparation timeout")
					}
					time.Sleep(20 * time.Second)
					if posts.Load() != 0 || wait.Err() != nil {
						t.Error("network timer or website request started before user confirmation")
					}
					for _, p := range ports {
						select {
						case <-p.closed:
							t.Error("released a port too soon")
						default:
						}
						if p.accept.Load() {
							t.Error("accepted a connection before confirmation")
						}
					}
					switch tc.action {
					case "continue":
						return ""
					case "timeout":
						<-wait.Done()
						return "" // A late confirmation must not start the check.
					case "close installer":
						cancel()
						return ""
					}
					return tc.action
				}
				tr := roundTrip(func(req *http.Request) (*http.Response, error) {
					posts.Add(1)
					defer req.Body.Close()
					end, ok := req.Context().Deadline()
					if !ok || time.Until(end) != 4*time.Second {
						t.Error("prompt consumed the network time budget")
					}
					raw, err := io.ReadAll(req.Body)
					if err != nil || len(raw) != 32 || req.ContentLength != 32 {
						t.Fatal("invalid website request")
					}
					key := secret(raw)
					reply := []byte{0}
					reply = append(reply, key.mac("result", 0, reply)...)
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {mediaType}},
						Body: io.NopCloser(bytes.NewReader(reply))}, nil
				})
				start := time.Now()
				got := check(ctx, tr, "https://site.example/check", testPeer, ready, listen)
				if got != tc.want || int(posts.Load()) != tc.posts {
					t.Fatalf("got %q after %d requests, want %q after %d", got, posts.Load(), tc.want, tc.posts)
				}
				if tc.action == "timeout" && time.Since(start) != 90*time.Second {
					t.Error("preparation did not expire at 90 seconds")
				}
				for _, p := range ports {
					select {
					case <-p.closed:
					default:
						t.Error("port still reserved")
					}
				}
			})
		})
	}
}

func TestCheckRejectsUnverifiedResults(t *testing.T) {
	for _, name := range []string{"HTTP only success", "incorrect signature", "extra byte", "rate limited", "exit changed",
		"redirect", "bad media", "network failure", "cancelled", "response from old request"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			tr := roundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				defer r.Body.Close()
				raw, err := io.ReadAll(r.Body)
				if err != nil || len(raw) != 32 {
					t.Fatal("invalid key length")
				}
				key := secret(raw)
				if hex.EncodeToString(key.mac("exit", 0, testPeer.AsSlice())) != r.Header.Get(proofHeader) {
					t.Fatal("missing exit proof")
				}
				response := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {mediaType}}}
				var mask byte
				switch name {
				case "HTTP only success":
					mask = 3
				case "rate limited":
					response.StatusCode = http.StatusTooManyRequests
				case "exit changed":
					response.StatusCode = http.StatusConflict
				case "redirect":
					response.StatusCode = http.StatusFound
					response.Header.Set("Location", "https://other.example/")
				case "bad media":
					response.Header.Set("Content-Type", "text/html")
				case "network failure":
					return nil, errors.New("unavailable")
				case "cancelled":
					cancel()
				case "response from old request":
					key = secret{}
				}
				body := append([]byte{mask}, key.mac("result", 0, []byte{mask})...)
				if name == "incorrect signature" {
					body[1] ^= 1
				}
				if name == "extra byte" {
					body = append(body, 0)
				}
				response.Body = io.NopCloser(bytes.NewReader(body))
				return response, nil
			})
			got := check(ctx, tr, "https://site.example/check", testPeer, nil,
				func(context.Context, uint16) (net.Listener, error) { return loopback(t), nil })
			want := "unknown"
			switch name {
			case "rate limited":
				want = "cooldown"
			case "exit changed":
				want = "changed"
			}
			if got != want || calls != 1 {
				t.Fatalf("got %q, want %q, requests %d", got, want, calls)
			}
		})
	}
}

func TestCheckNoSideEffects(t *testing.T) {
	tr := roundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected request")
		return nil, nil
	})
	unexpected := func(context.Context) string {
		t.Error("prompted before both ports were reserved")
		return "cancelled"
	}
	for _, endpoint := range []string{"", "http://site.example/", "https://site.example/?ip=example",
		"https://user@site.example/", "https://site.example/#fragment", "https://" + strings.Repeat(" ", 5)} {
		if got := check(t.Context(), tr, endpoint, testPeer, unexpected, nil); got != "unknown" {
			t.Error("invalid endpoint accepted")
		}
	}
	const endpoint = "https://site.example/check"
	if got := check(t.Context(), tr, endpoint, netip.MustParseAddr("127.0.0.1"), unexpected, nil); got != "unknown" {
		t.Error("private peer accepted")
	}
	if got := check(t.Context(), &http.Transport{Proxy: http.ProxyFromEnvironment}, endpoint, testPeer, unexpected, nil); got != "unknown" {
		t.Error("proxy accepted")
	}
	first := loopback(t)
	got := check(t.Context(), tr, endpoint, testPeer, unexpected, func(_ context.Context, port uint16) (net.Listener, error) {
		if port == controlPort {
			return first, nil
		}
		return nil, errors.New("address in use")
	})
	if got != "busy" || first.Close() == nil {
		t.Error("second bind failure must release the first listener")
	}
}

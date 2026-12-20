package browserhost

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/homebrowser"
)

func TestBrowserSiteCheckCategories(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		target string
		want   error
	}{
		{"access", 403, "", ErrPageLogin},
		{"missing", 404, "", ErrPageHTTP},
		{"redirect", 302, "http://other.invalid/sensitive", ErrPageRedirect},
		{"https-port", 301, "https://127.0.0.1/sensitive", ErrPageRedirect},
		{"download", 200, "", ErrPageContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			p := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if test.target != "" {
					w.Header().Set("Location", test.target)
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte("sensitive"))
			})
			err := CheckWindow(t.Context(), p.StartURL())
			if !errors.Is(err, test.want) || requests.Load() != 1 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unexpected diagnostic or repeated request", err)
			}
		})
	}
	for _, raw := range []string{"169.254.169.254:80", "192.0.2.1:80", "[::1]:80", "127.0.0.1:0"} {
		if err := CheckWeb(t.Context(), netip.MustParseAddrPort(raw), false); !errors.Is(err, homebrowser.ErrInvalidSession) {
			t.Fatalf("unsafe check for %s", raw)
		}
	}
}

func TestBrowserSiteRejectsUntrustedCertificate(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: l, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected HTTP request over untrusted TLS")
	})}}
	server.StartTLS()
	defer server.Close()
	if err := CheckWeb(t.Context(), l.Addr().(*net.TCPAddr).AddrPort(), true); !errors.Is(err, ErrPageTLS) {
		t.Fatalf("expected certificate error, got %v", err)
	}
}

func fixture(t *testing.T, h http.HandlerFunc) homebrowser.Policy {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &httptest.Server{Listener: l, Config: &http.Server{Handler: h}}
	s.Start()
	t.Cleanup(s.Close)
	p, err := homebrowser.NewPolicy(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBrowserWindowEndpoints(t *testing.T) {
	for _, address := range []string{"http://127.0.0.1/", "https://127.0.0.1", "https://10.0.0.1:8443/", "http://10.0.0.1:2000", "http://172.16.1.2:81/", "http://192.168.5.2:65535"} {
		p, err := homebrowser.NewPolicy(address)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = endpoint(p); err != nil {
			t.Errorf("failed valid %q", address)
		}
	}
	for _, address := range []string{"", "https://127.0.0.1/account", "https://localhost/", "http://localhost/", "http://example.invalid", "http://0.0.0.0", "http://169.254.1.1", "http://100.64.0.1", "http://192.0.2.1", "http://172.32.0.1", "http://127.0.0.1:0", "http://127.0.0.1/admin", "http://127.0.0.1/?", "http://127.0.0.1/?part=2", "http://127.0.0.1/#extra", "http://user@127.0.0.1/", "http://[::1]/"} {
		p, err := homebrowser.NewPolicy(address)
		if err != nil {
			continue
		}
		if _, err = endpoint(p); err == nil {
			t.Errorf("allowed %q", address)
		}
	}
}

func TestBrowserWindowRedirectDestinations(t *testing.T) {
	for _, test := range []struct{ start, location, want string }{
		{"http://127.0.0.1/", "https://127.0.0.1:443", "https://127.0.0.1/"},
		{"http://127.0.0.1:8080/", "https://127.0.0.1:8080/app/", "https://127.0.0.1:8080/app/"},
		{"https://127.0.0.1/ui/", "menu?q=lang", "https://127.0.0.1/ui/menu?q=lang"},
		{"http://127.0.0.1/", "https://127.0.0.1:8443/", ""},
		{"http://127.0.0.1:8080/", "https://127.0.0.1/", ""},
		{"http://127.0.0.1/", "http://127.0.0.1:443/", ""},
		{"https://127.0.0.1/", "http://127.0.0.1:443/", ""},
		{"https://127.0.0.1/", "https://127.0.0.2/", ""},
		{"https://127.0.0.1/", "https://localhost/", ""},
		{"https://127.0.0.1/", "https://user@127.0.0.1/", ""},
		{"https://127.0.0.1/", "https://127.0.0.1/%2fhost", ""},
		{"https://127.0.0.1/", "//other.invalid/path", ""},
		{"https://127.0.0.1/", "file:///private", ""},
		{"https://127.0.0.1/", "/%5csecret", ""},
		{"https://127.0.0.1/", "/?x=%0a", ""},
		{"https://127.0.0.1/", "/#fragment", ""},
	} {
		u, _ := url.Parse(test.start)
		target, _ := localAddress(u)
		for _, code := range []int{301, 302, 303, 307, 308} {
			res := &http.Response{StatusCode: code, Header: http.Header{"Location": {test.location}}}
			next, address, err := windowRedirect(u, target, res)
			if next != test.want || (err != nil) != (test.want == "") {
				t.Fatalf("%d %s -> %q = %s, %v", code, test.start, test.location, next, err)
			}
			if err == nil {
				final, _ := url.Parse(next)
				if expected, e := localAddress(final); e != nil || address != expected {
					t.Fatal("unexpected dial address")
				}
			}
		}
	}
}

func TestBrowserWindowRedirectLimits(t *testing.T) {
	for _, test := range []struct {
		name string
		hits int32
	}{
		{"limit", maxWindowRedirects + 1},
		{"loop", 2},
		{"duplicate", 1},
		{"non-navigation", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			p := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				n := requests.Add(1)
				w.Header().Set("Location", "/"+strconv.Itoa(int(n)))
				switch test.name {
				case "loop":
					if n > 1 {
						w.Header().Set("Location", "/")
					}
				case "duplicate":
					w.Header().Add("Location", "/other")
				case "non-navigation":
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.WriteHeader(http.StatusFound)
			})
			if err := CheckWindow(t.Context(), p.StartURL()); !errors.Is(err, ErrPageRedirect) || requests.Load() != test.hits {
				t.Fatalf("got %v after %d requests", err, requests.Load())
			}
		})
	}
}

func TestBrowserWindowFetch(t *testing.T) {
	const sample = "<!doctype html><p>本地网页</p>"
	var count atomic.Int32
	p := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Method != "GET" || r.RequestURI != "/" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("unexpected request")
		}
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		w.Header().Set("Set-Cookie", "test=unused")
		_, _ = w.Write([]byte(sample))
	})
	for range 2 {
		data, err := fetch(t.Context(), p)
		if err != nil || string(data) != sample {
			t.Fatal("fetch failed", err)
		}
	}
	if count.Load() != 2 {
		t.Fatal("unexpected request count")
	}
}

func TestBrowserWindowRejectResponses(t *testing.T) {
	for _, scenario := range []string{"redirect", "status", "encoding", "binary", "charset", "invalid", "attachment", "duplicate", "oversize", "empty"} {
		t.Run(scenario, func(t *testing.T) {
			var count atomic.Int32
			p := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				count.Add(1)
				w.Header().Set("Content-Type", "text/html")
				switch scenario {
				case "redirect":
					http.Redirect(w, r, "/", http.StatusFound)
					return
				case "status":
					w.WriteHeader(http.StatusUnauthorized)
				case "encoding":
					w.Header().Set("Content-Encoding", "gzip")
				case "binary":
					w.Header().Set("Content-Type", "application/octet-stream")
				case "charset":
					w.Header().Set("Content-Type", "text/html; charset=utf-16")
				case "invalid":
					_, _ = w.Write([]byte{0xff})
					return
				case "attachment":
					w.Header().Set("Content-Disposition", "attachment")
				case "duplicate":
					w.Header().Add("Content-Type", "text/html")
				case "oversize":
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					_, _ = w.Write([]byte(strings.Repeat("x", maxPage+1)))
					return
				case "empty":
					return
				}
				_, _ = w.Write([]byte("example"))
			})
			data, err := fetch(t.Context(), p)
			if !errors.Is(err, errPage) || data != nil || count.Load() != 1 {
				t.Fatal("unexpected response or request count", err, count.Load())
			}
		})
	}
}

func TestBrowserWindowCancelFetch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	disconnected := make(chan struct{})
	p := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		cancel()
		select {
		case <-r.Context().Done():
			close(disconnected)
		case <-time.After(2 * time.Second):
		}
	})
	if data, err := fetch(ctx, p); err == nil || data != nil {
		t.Fatal("accepted incomplete page")
	}
	select {
	case <-disconnected:
	case <-time.After(3 * time.Second):
		t.Fatal("origin remained open")
	}
}

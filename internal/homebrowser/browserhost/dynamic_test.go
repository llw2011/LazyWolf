package browserhost

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"lazywolf/internal/homebrowser"
)

func dynamicFixture(t *testing.T, h http.HandlerFunc) homebrowser.Policy {
	t.Helper()
	p, err := homebrowser.NewDynamicPolicy(fixture(t, h).StartURL())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBrowserWindowDynamicScope(t *testing.T) {
	p, _ := homebrowser.NewPolicy("http://127.0.0.1/")
	if _, err := newSite(p); err == nil {
		t.Fatal("static grant admitted")
	}
	for _, raw := range []string{"http://192.0.2.1/", "http://example.invalid/", "http://127.0.0.1/root", "https://127.0.0.1/private"} {
		p, err := homebrowser.NewDynamicPolicy(raw)
		if err == nil {
			if _, err := newSite(p); err == nil {
				t.Fatal("unsupported target", raw)
			}
		}
	}
	var hits atomic.Int32
	p = dynamicFixture(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.RequestURI != "/state.json?q=%E5%AE%B6" || r.Method != http.MethodGet ||
			r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get("Cookie") != "" {
			t.Error("wrong resource request")
		}
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.Header().Set("Set-Cookie", "unused=1")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	s, err := newSite(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "http://127.0.0.1/", "file:///tmp", "//127.0.0.1/", "/%2fother", "/%5chost", "/path#extra", "/?a=%0d%0a", "/" + strings.Repeat("x", 4096)} {
		if _, data, err := s.load(t.Context(), path, "Fetch"); err == nil || data != nil {
			t.Error("accepted invalid resource")
		}
	}
	for _, kind := range []string{"Document", "Preflight", "WebSocket", "EventSource", "Other"} {
		if _, data, err := s.load(t.Context(), "/", kind); err == nil || data != nil {
			t.Error("accepted invalid type", kind)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("invalid request reached origin")
	}
	for _, kind := range []string{"Fetch", "XHR"} {
		m, b, err := s.load(t.Context(), "/state.json?q=%E5%AE%B6", kind)
		if err != nil || m != "application/json; charset=utf-8" || string(b) != `{"ok":true}` {
			t.Fatal("missing JSON response", err)
		}
	}
	if hits.Load() != 2 || s.left != siteBudget-2*len(`{"ok":true}`) {
		t.Fatal("body budget mismatch")
	}
}

func TestBrowserWindowDynamicRejectResponses(t *testing.T) {
	var hits atomic.Int32
	p := dynamicFixture(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/followed", http.StatusFound)
			return
		case "/encoding":
			w.Header().Set("Content-Encoding", "br")
		case "/attachment":
			w.Header().Set("Content-Disposition", "attachment")
		case "/duplicate":
			w.Header().Add("Content-Type", "text/plain")
		case "/binary":
			w.Header().Set("Content-Type", "application/octet-stream")
		case "/html":
			w.Header().Set("Content-Type", "text/html")
		case "/invalid":
			_, _ = w.Write([]byte{0xff})
			return
		case "/oversize":
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte(strings.Repeat("x", maxAsset+1)))
			return
		default:
			t.Error("unexpected request")
		}
		_, _ = w.Write([]byte("{}"))
	})
	s, err := newSite(p)
	if err != nil {
		t.Fatal(err)
	}
	rejected := []string{"/redirect", "/encoding", "/attachment", "/duplicate", "/binary", "/html", "/invalid", "/oversize"}
	for _, path := range rejected {
		m, b, err := s.load(t.Context(), path, "Fetch")
		if !errors.Is(err, errPage) || b != nil || m != "" {
			t.Error("not denied", path)
		}
	}
	s.left = 0
	if _, _, err := s.load(t.Context(), "/over-budget", "Script"); !errors.Is(err, errPage) || int(hits.Load()) != len(rejected) {
		t.Fatal("response limit")
	}
}

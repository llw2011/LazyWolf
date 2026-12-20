package console

import (
	"net/http"
	"strings"
	"testing"
)

func TestReverseProxyHostAllowedWithoutConsoleHost(t *testing.T) {
	ts := newTS(t, true)
	proxyHost := func(r *http.Request) {
		r.Host = "home.example.test:8443"
		r.Header.Set("Origin", "https://home.example.test:8443")
	}
	// Unauthenticated page through a loopback reverse proxy must open
	// without -console-host.
	want(t, ts.req("GET", "/", nil, proxyHost), 200, "")

	// Same-port foreign Host is still DNS-rebinding: refuse.
	want(t, ts.req("GET", "/", nil, func(r *http.Request) {
		r.Host = "evil.example:7660"
	}), 421, "bad_host")

	// Non-loopback peer with a public Host stays refused.
	want(t, ts.req("GET", "/", nil, from("192.0.2.10"), func(r *http.Request) {
		r.Host = "home.example.test:8443"
	}), 421, "bad_host")
}

func TestReverseProxyHostLearnedAfterLogin(t *testing.T) {
	ts := newTS(t, true)
	proxy := func(r *http.Request) {
		r.Host = "family.example.net:8443"
		if r.Header.Get("Origin") != "" {
			r.Header.Set("Origin", "https://family.example.net:8443")
		}
	}
	// Before login, claim URLs must not advertise the public name yet.
	ts.login()
	before := ts.srv.advertisedHosts()
	for _, h := range before {
		if strings.Contains(h, "family.example.net") {
			t.Fatalf("public host learned before proxy login: %v", before)
		}
	}

	// Authed request through the reverse proxy learns the front-door name.
	want(t, ts.req("GET", "/api/status", nil, proxy), 200, "")
	got := ts.srv.advertisedHosts()
	found := false
	for _, h := range got {
		if h == "family.example.net:8443" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected learned host in %v", got)
	}
	urls, _ := ts.srv.claimURLs("/claim/x")
	if len(urls) != 1 || urls[0] != "http://family.example.net:8443/claim/x" {
		t.Fatalf("claim URLs %v", urls)
	}
}

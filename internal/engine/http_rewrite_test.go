package engine

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestHTTPOriginURLRewriteBoundary(t *testing.T) {
	const target = "app.example.test:8080"
	const vip = "10.66.67.1:8080"
	for _, tc := range []struct{ name, value, from, want string }{
		{"absolute", "http://app.example.test:8080/login?q=one%20two#next", target, "http://10.66.67.1:8080/login?q=one%20two#next"},
		{"host case", "http://APP.EXAMPLE.TEST:8080/", target, "http://10.66.67.1:8080/"},
		{"scheme relative", "//app.example.test:8080/login", target, "//10.66.67.1:8080/login"},
		{"escaped path", "http://app.example.test:8080/a%2Fb?q=%0D%0Avalue", target, "http://10.66.67.1:8080/a%2Fb?q=%0D%0Avalue"},
		{"default port", "http://app.example.test/login", "app.example.test:80", "http://10.66.67.1:8080/login"},
		{"IPv6 target", "http://[::1]:8080/login", "[::1]:8080", "http://10.66.67.1:8080/login"},
		{"relative", "/login?next=http://app.example.test:8080/", target, "/login?next=http://app.example.test:8080/"},
		{"external", "https://login.example.test/", target, "https://login.example.test/"},
		{"no HTTPS downgrade", "https://app.example.test:8080/login", target, "https://app.example.test:8080/login"},
		{"other port", "http://app.example.test:8081/login", target, "http://app.example.test:8081/login"},
		{"no implicit nondefault port", "http://app.example.test/login", target, "http://app.example.test/login"},
		{"noncanonical port", "http://app.example.test:080/", "app.example.test:80", "http://app.example.test:080/"},
		{"host suffix", "http://app.example.test.evil.test:8080/", target, "http://app.example.test.evil.test:8080/"},
		{"userinfo", "http://user@app.example.test:8080/", target, "http://user@app.example.test:8080/"},
		{"userinfo lookalike", "http://app.example.test:8080@outside.test/", target, "http://app.example.test:8080@outside.test/"},
		{"opaque", "http:app.example.test:8080/login", target, "http:app.example.test:8080/login"},
		{"backslash host", `http://app.example.test:8080\@outside.test/`, target, `http://app.example.test:8080\@outside.test/`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := rewriteHTTPOriginURL(tc.value, tc.from, vip)
			if got != tc.want || strings.ContainsAny(got, "\r\n") {
				t.Fatalf("rewrite = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHTTPCookieDomainPreservesScopeAndAttributes(t *testing.T) {
	const target = "app.example.test"
	const vip = "10.66.67.1"
	for _, tc := range []struct{ name, value, want string }{
		{"attributes", "session=fixture; Domain=app.example.test; Path=/login; Secure; HttpOnly; SameSite=Strict; Max-Age=30; Priority=High", "session=fixture; Domain=10.66.67.1; Path=/login; Secure; HttpOnly; SameSite=Strict; Max-Age=30; Priority=High"},
		{"case and dot", "session=fixture; dOmAiN=.APP.EXAMPLE.TEST; Path=/; SameSite=Lax", "session=fixture; dOmAiN=10.66.67.1; Path=/; SameSite=Lax"},
		{"expiry and unknown", "session=fixture; Domain=app.example.test; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Secure; Partitioned; Future=unchanged", "session=fixture; Domain=10.66.67.1; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Secure; Partitioned; Future=unchanged"},
		{"host only", "session=fixture; Path=/; HttpOnly", "session=fixture; Path=/; HttpOnly"},
		{"external", "session=fixture; Domain=other.test; Path=/", "session=fixture; Domain=other.test; Path=/"},
		{"parent scope", "session=fixture; Domain=.example.test; Path=/", "session=fixture; Domain=.example.test; Path=/"},
		{"duplicate domain", "session=fixture; Domain=other.test; Domain=app.example.test", "session=fixture; Domain=other.test; Domain=app.example.test"},
		{"duplicate same domain", "session=fixture; Domain=app.example.test; Domain=app.example.test", "session=fixture; Domain=app.example.test; Domain=app.example.test"},
		{"domain without equals", "session=fixture; Domain; Domain=app.example.test", "session=fixture; Domain; Domain=app.example.test"},
		{"quoted domain", `session=fixture; Domain="app.example.test"`, `session=fixture; Domain="app.example.test"`},
		{"invalid name", "bad name=fixture; Domain=app.example.test", "bad name=fixture; Domain=app.example.test"},
		{"domain port", "session=fixture; Domain=app.example.test:8080", "session=fixture; Domain=app.example.test:8080"},
		{"two dots", "session=fixture; Domain=..app.example.test", "session=fixture; Domain=..app.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rewriteHTTPCookieDomain(tc.value, target, vip); got != tc.want {
				t.Fatalf("cookie = %q, want %q", got, tc.want)
			}
		})
	}
	if got := rewriteHTTPCookieDomain("session=fixture; Domain=::1", "::1", vip); got != "session=fixture; Domain=::1" {
		t.Fatal("invalid source domain became a valid VIP cookie")
	}
}

func TestHTTPResponseRewriteRejectsControlCharactersBeforeMutation(t *testing.T) {
	for _, header := range []string{"Location", "Set-Cookie"} {
		for _, control := range []string{"\r\nInjected: true", "\x00", "\x7f"} {
			h := http.Header{"Location": {"http://app.example.test:8080/login"}, "Set-Cookie": {"session=fixture; Domain=app.example.test"}}
			h.Add(header, "invalid"+control)
			before := h.Clone()
			if err := rewriteHTTPResponseHeaders(h, "app.example.test:8080", "10.66.67.1:8080", "10.66.67.1"); err == nil {
				t.Fatalf("accepted control character in %s", header)
			}
			if !reflect.DeepEqual(before, h) {
				t.Fatal("partially changed headers before rejecting response")
			}
		}
	}
}

func TestHTTPCompatResponseMappingAndReferer(t *testing.T) {
	r, target := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		host, _, err := net.SplitHostPort(req.Host)
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Location", "http://"+req.Host+"/login?q=one%20two#next")
		w.Header().Add("Set-Cookie", "session=fixture; Domain="+host+"; Path=/login; HttpOnly; SameSite=Strict")
		w.Header().Add("Set-Cookie", "scoped=fixture; Path=/private; Secure; HttpOnly; SameSite=None")
		w.Header().Add("Set-Cookie", "external=fixture; Domain=outside.test; Path=/")
		w.Header().Set("WWW-Authenticate", `Basic realm="fixture"`)
		if req.URL.Path == "/external" {
			w.Header().Set("Location", "https://outside.test/login")
		}
		w.WriteHeader(http.StatusFound)
		fmt.Fprintf(w, "%s|%s|%s|%s", req.Host, req.Header.Get("Referer"), req.Header.Get("Cookie"), req.Header.Get("Authorization"))
	}))
	c, br := httpConn(t, r)
	for _, tc := range []struct{ path, ref, backendRef, location string }{
		{"/start", "http://10.66.67.1:8080/form?q=one%20two", "http://" + target + "/form?q=one%20two", "http://10.66.67.1:8080/login?q=one%20two#next"},
		{"/external", "https://outside.test/form", "https://outside.test/form", "https://outside.test/login"},
	} {
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nOrigin: http://10.66.67.1:8080\r\nReferer: %s\r\nCookie: existing=fixture\r\nAuthorization: Bearer fixture\r\n\r\n", tc.path, tc.ref)
		response := readHTTP(t, br)
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusFound || response.Header.Get("Location") != tc.location {
			t.Fatalf("response: status=%d location=%q err=%v", response.StatusCode, response.Header.Get("Location"), err)
		}
		if got, want := string(body), target+"|"+tc.backendRef+"|existing=fixture|Bearer fixture"; got != want {
			t.Fatalf("upstream request = %q, want %q", got, want)
		}
		wantCookies := []string{"session=fixture; Domain=10.66.67.1; Path=/login; HttpOnly; SameSite=Strict", "scoped=fixture; Path=/private; Secure; HttpOnly; SameSite=None", "external=fixture; Domain=outside.test; Path=/"}
		if got := response.Header.Values("Set-Cookie"); !reflect.DeepEqual(got, wantCookies) {
			t.Fatalf("cookies = %#v", got)
		}
		if response.Header.Get("WWW-Authenticate") != `Basic realm="fixture"` {
			t.Fatal("authentication challenge changed")
		}
	}
}

package console

import (
	"net/http"
	"strings"
	"testing"
)

func TestStripConsoleMount(t *testing.T) {
	cases := map[string]string{
		"/":                     "/",
		"/api/devices":          "/api/devices",
		"/lazywolf":             "/lazywolf",
		"/lazywolf/":            "/lazywolf/",
		"/lazywolf/admin":       "/",
		"/lazywolf/admin/":      "/",
		"/lazywolf/app.js":      "/app.js",
		"/lazywolf/api/devices": "/api/devices",
		"/lazywolf/api/":        "/api/",
		"/claim/abc":            "/claim/abc",
		"/lazywolf/claim/abc":   "/claim/abc",
	}
	for in, want := range cases {
		if got := stripConsoleMount(in); got != want {
			t.Errorf("stripConsoleMount(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestConsoleMountServesUIAndAPI(t *testing.T) {
	ts := newTS(t, true)
	ts.login()

	root := ts.req("GET", "/", nil)
	for _, path := range []string{"/lazywolf", "/lazywolf/", "/lazywolf/admin/api/devices"} {
		want(t, ts.req("GET", path, nil), 404, "")
	}
	mounted := ts.req("GET", "/lazywolf/admin/", nil)
	want(t, root, 200, "")
	want(t, mounted, 200, "")
	if root.Body.String() != mounted.Body.String() {
		t.Fatal("GET /lazywolf/admin/ body differs from GET /")
	}
	if !strings.Contains(mounted.Body.String(), "访问令牌") {
		t.Fatal("mounted console HTML missing 访问令牌")
	}

	jsRoot := ts.req("GET", "/app.js", nil)
	jsMounted := ts.req("GET", "/lazywolf/app.js", nil)
	want(t, jsRoot, 200, "")
	want(t, jsMounted, 200, "")
	if jsRoot.Body.String() != jsMounted.Body.String() {
		t.Fatal("GET /lazywolf/app.js body differs from GET /app.js")
	}

	devs := ts.req("GET", "/api/devices", nil)
	devsMounted := ts.req("GET", "/lazywolf/api/devices", nil)
	want(t, devs, 200, "")
	want(t, devsMounted, 200, "")
	if devs.Body.String() != devsMounted.Body.String() {
		t.Fatal("GET /lazywolf/api/devices body differs from GET /api/devices")
	}
	if devsMounted.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("mounted API Cache-Control %q", devsMounted.Header().Get("Cache-Control"))
	}

	// Family claims stay at root /claim/; the console prefix must not alias them.
	claimAlias := ts.req("GET", "/lazywolf/claim/not-a-real-token", nil)
	if claimAlias.Code != http.StatusNotFound {
		t.Fatalf("GET /lazywolf/claim/... = %d, want 404", claimAlias.Code)
	}
}

func TestConsoleMountBearerAndRootAPI(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	_, secret := createReadToken(t, ts, "agent")

	mounted := ts.req("GET", "/lazywolf/api/devices", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Del("Cookie")
		r.Header.Del(CSRFHeader)
	})
	want(t, mounted, 200, "")

	root := ts.req("GET", "/api/devices", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Del("Cookie")
		r.Header.Del(CSRFHeader)
	})
	want(t, root, 200, "")

	// Cookie CSRF rules still apply on the mounted path when no Bearer token is used.
	mustCSRF := ts.req("POST", "/lazywolf/api/tokens", map[string]any{"name": "x", "ttl_days": 7, "scopes": []string{"read"}}, func(r *http.Request) {
		r.Header.Del(CSRFHeader)
	})
	want(t, mustCSRF, 403, "csrf")
}

func TestConsoleMountDoesNotOpenNewBearerRoutes(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	_, secret := createReadToken(t, ts, "agent")
	for _, path := range []string{"/lazywolf/api/status", "/api/status", "/lazywolf/api/settings", "/api/settings"} {
		w := ts.req("GET", path, nil, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+secret)
			r.Header.Del("Cookie")
			r.Header.Del(CSRFHeader)
		})
		if w.Code == 200 {
			t.Fatalf("%s unexpectedly allowed for a read token", path)
		}
	}
}

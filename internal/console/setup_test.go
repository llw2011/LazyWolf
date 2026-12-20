package console

import (
	"crypto/tls"
	"net/http"
	"strings"
	"testing"

	"lazywolf/internal/audit"
	"lazywolf/internal/auth"
)

func withHTTPS(r *http.Request) {
	r.TLS = &tls.ConnectionState{}
	if r.Header.Get("Origin") != "" {
		r.Header.Set("Origin", "https://127.0.0.1:7660")
	}
}

func withForwardedHTTPS(r *http.Request) {
	r.Header.Set("X-Forwarded-Proto", "https")
	if r.Header.Get("Origin") != "" {
		r.Header.Set("Origin", "https://127.0.0.1:7660")
	}
}

func TestSetupRequiresHTTPS(t *testing.T) {
	ts := newTS(t, false)
	want(t, ts.req("POST", "/api/setup", map[string]string{"password": testPW}), 403, "insecure_transport")
	if ts.st.HasAdminPassword() {
		t.Fatal("password set over HTTP")
	}
	// A spoofed forwarded header from a non-loopback client is ignored.
	want(t, ts.req("POST", "/api/setup", map[string]string{"password": testPW}, func(r *http.Request) {
		r.RemoteAddr = "203.0.113.10:50000"
		r.Header.Set("X-Forwarded-Proto", "https")
	}), 403, "insecure_transport")
	if ts.st.HasAdminPassword() {
		t.Fatal("password set from forwarded non-loopback request")
	}
}

func TestSetupPassword(t *testing.T) {
	ts := newTS(t, false)
	want(t, ts.req("POST", "/api/login", map[string]string{"password": testPW}), 503, "setup_required")
	want(t, ts.req("POST", "/api/setup", map[string]string{"password": "short"}, withHTTPS), 400, "invalid")
	want(t, ts.req("POST", "/api/setup", `{}`, withHTTPS), 400, "bad_request")
	want(t, ts.req("POST", "/api/setup", `{"password":"`+testPW+`","x":1}`, withHTTPS), 400, "bad_request")

	w := ts.req("POST", "/api/setup", map[string]string{"password": testPW}, withHTTPS)
	want(t, w, 200, "")
	if !ts.st.HasAdminPassword() {
		t.Fatal("password not stored")
	}
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == SessionCookie {
			c = k
		}
	}
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %+v", c)
	}
	if strings.Contains(w.Body.String(), c.Value) || strings.Contains(w.Body.String(), testPW) || strings.Contains(ts.logs.String(), testPW) || strings.Contains(ts.logs.String(), ts.st.AdminPasswordHash()) {
		t.Fatal("secret leaked")
	}
	ok, err := auth.Verify(ts.st.AdminPasswordHash(), []byte(testPW))
	if err != nil || !ok {
		t.Fatalf("stored hash does not match: %v %v", ok, err)
	}
	ts.cookie = c.Value
	want(t, ts.req("GET", "/api/session", nil), 200, "")

	// The setup entry disappears once a password is set, even over HTTPS.
	want(t, ts.req("POST", "/api/setup", map[string]string{"password": "another horse battery staple"}, withHTTPS), 404, "not_found")
	ok, err = auth.Verify(ts.st.AdminPasswordHash(), []byte(testPW))
	if err != nil || !ok {
		t.Fatal("existing password was replaced")
	}
}

func TestSetupViaLoopbackProxy(t *testing.T) {
	ts := newTS(t, false)
	w := ts.req("POST", "/api/setup", map[string]string{"password": testPW}, withForwardedHTTPS)
	want(t, w, 200, "")
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == SessionCookie {
			c = k
		}
	}
	if c == nil || !c.Secure {
		t.Fatalf("cookie %+v", c)
	}
}

func TestSetupRejectedWhenPasswordExists(t *testing.T) {
	ts := newTS(t, true)
	want(t, ts.req("POST", "/api/setup", map[string]string{"password": testPW}, withHTTPS), 404, "not_found")
	want(t, ts.req("POST", "/api/setup", map[string]string{"password": testPW}), 404, "not_found")
}

func TestSetupAudit(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, false, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
	want(t, ts.req("POST", "/api/setup", map[string]string{"password": testPW}), 403, "insecure_transport")
	if len(events) == 0 || events[len(events)-1].Action != audit.ActionPasswordUpdate || events[len(events)-1].Outcome == audit.OutcomeSuccess {
		t.Fatalf("expected a refused setup: %+v", events)
	}
	want(t, ts.req("POST", "/api/setup", map[string]string{"password": testPW}, withHTTPS), 200, "")
	e := events[len(events)-1]
	if e.Action != audit.ActionPasswordUpdate || e.Outcome != audit.OutcomeSuccess {
		t.Fatalf("expected successful setup: %+v", e)
	}
}

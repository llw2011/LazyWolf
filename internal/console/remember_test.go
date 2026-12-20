package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/auth"
	"lazywolf/internal/store"
)

func (ts *tsrv) rememberedLogin(mods ...func(*http.Request)) *http.Cookie {
	ts.t.Helper()
	w := ts.req("POST", "/api/login", map[string]any{"password": testPW, "remember": true}, mods...)
	want(ts.t, w, 200, "")
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		ts.t.Fatal("expected one login cookie")
	}
	c := cookies[0]
	if c.Name != SessionCookie || c.MaxAge != 30*24*3600 || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		ts.t.Fatal("incorrect remembered cookie attributes")
	}
	ts.cookie = c.Value
	return c
}

func (ts *tsrv) restartConsole() {
	ts.t.Helper()
	ts.srv.Close()
	ts.st.Close()
	st, err := store.Open(ts.dir)
	if err != nil {
		ts.t.Fatal(err)
	}
	ts.t.Cleanup(st.Close)
	cfg := ts.srv.cfg
	cfg.Store = st
	srv, err := New(cfg)
	if err != nil {
		ts.t.Fatal(err)
	}
	ts.st, ts.srv = st, srv
}

func TestRememberedSessionRestartAndFixedExpiry(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	ordinary := ts.cookie
	if _, err := os.Stat(filepath.Join(ts.dir, rememberFile)); !os.IsNotExist(err) {
		t.Fatal("ordinary login should not create remembered storage")
	}
	ts.cookie = "" // separate browser
	c := ts.rememberedLogin()
	expected := ts.clk.now().Add(30 * 24 * time.Hour)
	if c.Secure {
		t.Fatal("HTTP loopback cookie should work without TLS")
	}
	file, err := os.ReadFile(filepath.Join(ts.dir, rememberFile))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, []byte(c.Value)) || bytes.Contains(file, []byte(ts.st.AdminPasswordHash())) || strings.Contains(ts.logs.String(), c.Value) {
		t.Fatal("cookie or password verifier exposed")
	}
	if ts.syncCount() != 0 {
		t.Fatal("login triggered a tunnel store change")
	}
	ts.restartConsole()
	ts.cookie = ordinary
	want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
	ts.cookie = c.Value
	ts.clk.add(30*24*time.Hour - time.Second)
	w := ts.req("GET", "/lazywolf/api/session", nil)
	want(t, w, 200, "")
	var view struct {
		Idle time.Time `json:"idle_expires_at"`
		End  time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || !view.Idle.Equal(expected) || !view.End.Equal(expected) {
		t.Fatal("session should expose its fixed 30-day deadline")
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("refresh unexpectedly reissued cookie")
	}
	ts.clk.add(time.Second)
	want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
	ts.restartConsole()
	want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
}

func TestRememberedWarningStreamAfterIdleEndsOnLogout(t *testing.T) {
	clk := &clock{t: time.Now()}
	ts, rt, server := streamFixture(t, func(cfg *Config) { cfg.Now = clk.now })
	ts.rememberedLogin()
	clk.add(2 * 24 * time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, reader := openWarningStream(t, server.URL, ts.cookie, ctx)
	defer resp.Body.Close()
	if event, _ := readWarningEvent(t, reader); event != "warnings" {
		t.Fatal("remembered session lost its event stream after ordinary idle timeout")
	}
	want(t, ts.req("POST", "/api/logout", nil), 204, "")
	if event, _ := readWarningEvent(t, reader); event != "session" {
		t.Fatal("remembered logout left the warning stream open")
	}
	awaitSubscribers(t, rt, 0)
}

func TestRememberedLogoutRotationAndEvictionAreDurable(t *testing.T) {
	ts := newTS(t, true, func(c *Config) { c.MaxSessions = 2 })
	first := ts.rememberedLogin().Value
	ts.cookie = ""
	ts.clk.add(time.Second)
	second := ts.rememberedLogin().Value
	ts.cookie = ""
	ts.clk.add(time.Second)
	third := ts.rememberedLogin().Value
	ts.restartConsole()
	ts.cookie = first
	want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
	ts.cookie = second
	key, _ := tokenKey(second)
	stream, _, ok := ts.srv.sess.watch(key, true)
	if !ok {
		t.Fatal("unexpired remembered stream unavailable after restart")
	}
	ts.login() // downgrade existing remembered login to an ordinary session
	select {
	case <-stream:
	default:
		t.Fatal("rotated cookie left its stream active")
	}
	ts.cookie = third
	w := ts.req("POST", "/api/logout", nil)
	want(t, w, 204, "")
	if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatal("logout should expire browser cookie")
	}
	ts.restartConsole()
	for _, revoked := range []string{first, second, third} {
		ts.cookie = revoked
		want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
	}
}

func TestRememberedPasswordResetAndFileTamperFailClosed(t *testing.T) {
	ts := newTS(t, true)
	old := ts.rememberedLogin().Value
	replacement, err := auth.Hash([]byte(testPW), cheap) // reset, even to the same password
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.st.SetAdminPasswordHash(replacement); err != nil {
		t.Fatal(err)
	}
	want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
	ts.restartConsole()
	want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
	fresh := ts.rememberedLogin().Value
	path := filepath.Join(ts.dir, rememberFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var disk rememberedFile
	if err := json.Unmarshal(b, &disk); err != nil {
		t.Fatal(err)
	}
	disk.MAC[0] ^= 1
	b, err = json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	ts.restartConsole()
	for _, invalid := range []string{old, fresh} {
		ts.cookie = invalid
		want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
	}
	ts.login() // cookie-file damage must not lock out password authentication
	want(t, ts.req("GET", "/api/session", nil), 200, "")
}

func TestRememberedTransportAndWriteFailure(t *testing.T) {
	ts := newTS(t, true)
	req := map[string]any{"password": testPW, "remember": true}
	remote := func(r *http.Request) {
		r.RemoteAddr = "192.0.2.2:80"
		r.Header.Set("X-Forwarded-Proto", "https") // untrusted peer
	}
	want(t, ts.req("POST", "/api/login", req, remote), 403, "insecure_transport")
	want(t, ts.req("POST", "/api/login", req, func(r *http.Request) {
		r.Header.Set("X-Forwarded-For", "192.0.2.2") // local proxy that rewrites Host
	}), 403, "insecure_transport")
	for _, proxied := range []bool{false, true} {
		c := ts.rememberedLogin(func(r *http.Request) {
			if proxied {
				r.Header.Set("X-Forwarded-Proto", "https")
			} else {
				r.TLS = &tls.ConnectionState{}
			}
			r.Header.Set("Origin", "https://127.0.0.1:7660")
		})
		if !c.Secure {
			t.Fatal("HTTPS cookie missing Secure")
		}
	}
	want(t, ts.req("GET", "/api/session", nil, remote), 401, "unauthenticated")
	want(t, ts.req("GET", "/api/warnings/events", nil, remote), 401, "unauthenticated")
	// Force atomic writes to fail without modifying the real backing file.
	ts.srv.sess.dir = filepath.Join(ts.dir, "missing")
	for _, response := range []struct {
		path string
		body any
	}{
		{"/api/login", req}, {"/api/login", map[string]string{"password": testPW}}, {"/api/logout", nil},
	} {
		w := ts.req("POST", response.path, response.body)
		want(t, w, 503, "session_unavailable")
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("failed operation changed browser cookie")
		}
	}
	want(t, ts.req("GET", "/api/session", nil), 200, "")
	ts.srv.sess.dir = ts.dir
	want(t, ts.req("POST", "/api/logout", nil), 204, "")
	ts.restartConsole()
	want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
}

package console

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/auth"
	"lazywolf/internal/store"
)

// No listener is opened: requests go straight to the handler.

const testPW = "correct horse battery staple"

var cheap = auth.Params{Memory: 64, Time: 1, Threads: 1}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeRuntime struct {
	mu      sync.Mutex
	running store.Settings
	status  RuntimeStatus
}

func (f *fakeRuntime) Status() RuntimeStatus { f.mu.Lock(); defer f.mu.Unlock(); return f.status }
func (f *fakeRuntime) RunningSettings() store.Settings {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) logf(format string, a ...any) {
	l.mu.Lock()
	fmt.Fprintf(&l.b, format+"\n", a...)
	l.mu.Unlock()
}

func (l *logBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type tsrv struct {
	t      *testing.T
	srv    *Server
	st     *store.Store
	dir    string
	clk    *clock
	rt     *fakeRuntime
	logs   *logBuf
	cookie string
	syncs  int
	mu     sync.Mutex
}

func newTS(t *testing.T, withPW bool, mods ...func(*Config)) *tsrv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if withPW {
		h, err := auth.Hash([]byte(testPW), cheap)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetAdminPasswordHash(h); err != nil {
			t.Fatal(err)
		}
	}
	ts := &tsrv{t: t, st: st, dir: dir, clk: &clock{t: time.Date(2026, 10, 25, 4, 0, 0, 0, time.UTC)}, logs: &logBuf{}}
	ts.rt = &fakeRuntime{running: st.Settings()}
	st.OnChange(func() { ts.mu.Lock(); ts.syncs++; ts.mu.Unlock() })
	cfg := Config{
		Store: st, Runtime: ts.rt, Hosts: []string{"127.0.0.1:7660", "localhost:7660"},
		Logf: ts.logs.logf, Now: ts.clk.now,
		IsLocal: func(h string) bool { return h == "127.0.0.1" },
	}
	for _, m := range mods {
		m(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts.srv = srv
	ts.srv.hashParams = cheap
	t.Cleanup(func() {
		if strings.Contains(ts.logs.String(), testPW) {
			t.Error("password appears in the log")
		}
	})
	return ts
}

func (ts *tsrv) syncCount() int { ts.mu.Lock(); defer ts.mu.Unlock(); return ts.syncs }

// req builds a same-origin browser-like request; mods may break it.
func (ts *tsrv) req(method, path string, body any, mods ...func(*http.Request)) *httptest.ResponseRecorder {
	ts.t.Helper()
	var rd io.Reader
	if body != nil {
		if s, ok := body.(string); ok {
			rd = strings.NewReader(s)
		} else {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
	}
	r := httptest.NewRequest(method, "http://127.0.0.1:7660"+path, rd)
	r.RemoteAddr = "127.0.0.1:50000"
	if !safeMethod(method) {
		r.Header.Set(CSRFHeader, "1")
		r.Header.Set("Origin", "http://127.0.0.1:7660")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
	}
	if ts.cookie != "" {
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: ts.cookie})
	}
	for _, m := range mods {
		m(r)
	}
	w := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(w, r)
	return w
}

func (ts *tsrv) login() {
	ts.t.Helper()
	w := ts.req("POST", "/api/login", map[string]string{"password": testPW})
	if w.Code != 200 {
		ts.t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == SessionCookie {
			ts.cookie = c.Value
		}
	}
}

func want(t *testing.T, w *httptest.ResponseRecorder, code int, kind string) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("status %d, want %d: %s", w.Code, code, w.Body)
	}
	if kind != "" {
		var e apiError
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		if e.Error != kind {
			t.Fatalf("error %q, want %q: %s", e.Error, kind, w.Body)
		}
	}
}

func body[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %s: %v", w.Body, err)
	}
	return v
}

func header(k, v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set(k, v) } }
func from(ip string) func(*http.Request) {
	return func(r *http.Request) { r.RemoteAddr = ip + ":40000" }
}

func TestSetupRequired(t *testing.T) {
	ts := newTS(t, false)
	want(t, ts.req("POST", "/api/login", map[string]string{"password": testPW}), 503, "setup_required")
	want(t, ts.req("GET", "/api/devices", nil), 503, "setup_required")
	if w := ts.req("GET", "/", nil); w.Code != 200 { // the page still explains what to do
		t.Fatalf("page: %d", w.Code)
	}
}

func TestLogin(t *testing.T) {
	ts := newTS(t, true)
	want(t, ts.req("POST", "/api/login", map[string]string{"password": "wrong password!!"}), 401, "bad_password")
	want(t, ts.req("POST", "/api/login", `{"password":"`+testPW+`","x":1}`), 400, "bad_request")
	want(t, ts.req("POST", "/api/login", `{}`), 400, "bad_request")
	w := ts.req("POST", "/api/login", map[string]string{"password": testPW})
	want(t, w, 200, "")
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == SessionCookie {
			c = k
		}
	}
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Secure || len(c.Value) != 43 {
		t.Fatalf("cookie %+v", c)
	}
	if strings.Contains(w.Body.String(), c.Value) {
		t.Fatal("token in body")
	}
	ts.cookie = c.Value
	want(t, ts.req("GET", "/api/session", nil), 200, "")
	if strings.Contains(ts.logs.String(), c.Value) {
		t.Fatal("session token logged")
	}
	last := "A"
	if c.Value[42:] == last {
		last = "B" // a different token, not the same one 1 time in 64
	}
	ts.cookie = c.Value[:42] + last
	want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
}

func TestLoginLockoutBackoff(t *testing.T) {
	ts := newTS(t, true)
	bad := map[string]string{"password": "wrong password!!"}
	for i := 0; i < 4; i++ {
		want(t, ts.req("POST", "/api/login", bad), 401, "bad_password")
	}
	want(t, ts.req("POST", "/api/login", bad), 401, "bad_password") // 5th: locks
	if !strings.Contains(ts.logs.String(), "WARN 5 failed logins from 127.0.0.1; locked out for 1m0s") {
		t.Fatalf("no WARN: %s", ts.logs)
	}
	w := ts.req("POST", "/api/login", map[string]string{"password": testPW}) // right password, still locked
	want(t, w, 429, "locked")
	if w.Header().Get("Retry-After") != "60" {
		t.Fatalf("Retry-After %q", w.Header().Get("Retry-After"))
	}
	want(t, ts.req("POST", "/api/login", map[string]string{"password": testPW}, from("127.0.0.2")), 200, "") // other address unaffected

	ts.clk.add(61 * time.Second)
	for i := 0; i < 5; i++ {
		want(t, ts.req("POST", "/api/login", bad), 401, "bad_password")
	}
	w = ts.req("POST", "/api/login", bad)
	want(t, w, 429, "locked")
	if w.Header().Get("Retry-After") != "120" { // doubled
		t.Fatalf("second lock Retry-After %q", w.Header().Get("Retry-After"))
	}
	ts.clk.add(121 * time.Second)
	ts.login() // success resets
	for i := 0; i < 4; i++ {
		want(t, ts.req("POST", "/api/login", bad), 401, "bad_password")
	}
	ts.cookie = ""
	ts.login() // 4 failures after a reset: not locked
}

func TestLimiterCap(t *testing.T) {
	l := newLoginLimiter(LoginLimits{FreeFailures: 3, BaseLock: time.Minute, MaxLock: 5 * time.Minute, Forget: time.Hour}, 8)
	now := time.Unix(0, 0)
	var locks []time.Duration
	for i := 0; i < 15; i++ {
		if d, _ := failOnce(t, l, "a", now); d > 0 {
			locks = append(locks, d)
			now = now.Add(d)
		}
	}
	if fmt.Sprint(locks) != "[1m0s 2m0s 4m0s 5m0s 5m0s]" {
		t.Fatalf("locks %v", locks)
	}
	now = now.Add(2 * time.Hour) // forgotten
	if d, n := failOnce(t, l, "a", now); d != 0 || n != 1 {
		t.Fatalf("not forgotten: %v %d", d, n)
	}
}

func failOnce(t *testing.T, l *loginLimiter, ip string, now time.Time) (time.Duration, int) {
	t.Helper()
	if res, _, _ := l.admit(ip, now); res != admitOK {
		t.Fatalf("admit %s: %v", ip, res)
	}
	return l.release(ip, now, outcomeFail)
}

func TestLimiterReservations(t *testing.T) {
	l := newLoginLimiter(LoginLimits{FreeFailures: 3, BaseLock: time.Minute, MaxLock: 5 * time.Minute, Forget: time.Hour}, 4)
	now := time.Unix(0, 0)
	if res, _, _ := l.admit("a", now); res != admitOK {
		t.Fatalf("admit a: %v", res)
	}
	failOnce(t, l, "b", now)
	// a: 1 in flight (from above) + 2 more = 3 = FreeFailures.
	for i := 0; i < 2; i++ {
		if res, _, _ := l.admit("a", now); res != admitOK {
			t.Fatalf("admit %d: %v", i, res)
		}
	}
	if res, wait, _ := l.admit("a", now); res != admitBusy || wait != time.Second {
		t.Fatalf("4th in flight: %v %v", res, wait)
	}
	if res, _, _ := l.admit("b", now); res != admitOK { // b: 1 failure + 1 in flight; pending now 4
		t.Fatalf("b: %v", res)
	}
	if res, _, warn := l.admit("c", now); res != admitFull || !warn {
		t.Fatalf("global cap: %v %v", res, warn)
	}
	if res, _, warn := l.admit("d", now); res != admitFull || warn {
		t.Fatalf("global cap warns once a minute: %v %v", res, warn)
	}
	l.release("b", now, outcomeNone) // no check happened: not a failure
	l.release("a", now, outcomeNone)
	if res, _, _ := l.admit("a", now); res != admitOK {
		t.Fatalf("a after a non-attempt: %v", res)
	}
	// a now has 3 in flight; two fail, one succeeds: success clears the
	// failures, so later failures start from zero.
	l.release("a", now, outcomeFail)
	l.release("a", now, outcomeOK)
	if d, n := l.release("a", now, outcomeFail); d != 0 || n != 1 {
		t.Fatalf("after success: lock %v fails %d", d, n)
	}
	if l.inFlight() != 0 {
		t.Fatalf("in flight %d", l.inFlight())
	}
	// Three settled failures lock; nothing is in flight when they do.
	failOnce(t, l, "a", now)
	if d, _ := failOnce(t, l, "a", now); d != time.Minute {
		t.Fatalf("lock %v", d)
	}
	if res, _, _ := l.admit("a", now); res != admitLocked {
		t.Fatalf("locked: %v", res)
	}
}

// TestConcurrentLoginsBounded: a burst of parallel wrong passwords from
// one address gets at most FreeFailures real verifications; the rest are
// refused at once with 429, nothing queues, and other addresses still
// log in.
func TestConcurrentLoginsBounded(t *testing.T) {
	ts := newTS(t, true)
	var mu sync.Mutex
	var checks int
	real := ts.srv.checkPW
	ts.srv.checkPW = func(h string, pw []byte) (bool, error) {
		mu.Lock()
		checks++
		mu.Unlock()
		time.Sleep(20 * time.Millisecond) // keep requests overlapping
		return real(h, pw)
	}
	base := runtime.NumGoroutine()
	const n = 50
	codes := make([]int, n)
	kinds := make([]string, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			w := ts.req("POST", "/api/login", map[string]string{"password": "wrong password!!"})
			var e apiError
			_ = json.Unmarshal(w.Body.Bytes(), &e)
			codes[i], kinds[i] = w.Code, e.Error
		}(i)
	}
	close(start)
	wg.Wait()
	var unauth, limited int
	for i, c := range codes {
		switch {
		case c == 401 && kinds[i] == "bad_password":
			unauth++
		case c == 429 && (kinds[i] == "busy" || kinds[i] == "locked"):
			limited++
		default:
			t.Fatalf("request %d: %d %q", i, c, kinds[i])
		}
	}
	mu.Lock()
	got := checks
	mu.Unlock()
	if got > DefaultLoginLimits.FreeFailures || got != unauth || unauth+limited != n || limited < n-DefaultLoginLimits.FreeFailures {
		t.Fatalf("verifications %d, 401s %d, 429s %d", got, unauth, limited)
	}
	t.Logf("%d parallel wrong passwords: %d verified (401), %d refused (429)", n, unauth, limited)
	if ts.srv.lim.inFlight() != 0 {
		t.Fatalf("%d attempts still reserved", ts.srv.lim.inFlight())
	}
	if got == DefaultLoginLimits.FreeFailures { // all five failed: locked even for the right password
		want(t, ts.req("POST", "/api/login", map[string]string{"password": testPW}), 429, "locked")
	}
	want(t, ts.req("POST", "/api/login", map[string]string{"password": testPW}, from("127.0.0.2")), 200, "")
	waitGoroutines(t, base)
}

// TestLoginGlobalPendingCap: across addresses at most MaxPending logins are
// outstanding; one more is refused immediately, not queued.
func TestLoginGlobalPendingCap(t *testing.T) {
	ts := newTS(t, true, func(c *Config) { c.MaxPending = 3; c.VerifySlots = 2; c.VerifyWait = 5 * time.Second })
	gate := make(chan struct{})
	real := ts.srv.checkPW
	ts.srv.checkPW = func(h string, pw []byte) (bool, error) {
		<-gate
		return real(h, pw)
	}
	base := runtime.NumGoroutine()
	var wg sync.WaitGroup
	codes := make([]int, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = ts.req("POST", "/api/login", map[string]string{"password": testPW}, from(fmt.Sprintf("10.0.0.%d", i+1))).Code
		}(i)
	}
	deadline := time.Now().Add(5 * time.Second)
	for ts.srv.lim.inFlight() < 3 {
		if time.Now().After(deadline) {
			t.Fatal("logins never admitted")
		}
		time.Sleep(time.Millisecond)
	}
	t0 := time.Now()
	w := ts.req("POST", "/api/login", map[string]string{"password": testPW}, from("10.0.0.9"))
	want(t, w, 429, "busy")
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("refusal took %v", d)
	}
	if !strings.Contains(ts.logs.String(), "WARN too many login attempts pending at once") {
		t.Fatalf("no WARN: %s", ts.logs)
	}
	close(gate)
	wg.Wait()
	if fmt.Sprint(codes) != "[200 200 200]" {
		t.Fatalf("held logins: %v", codes)
	}
	want(t, ts.req("POST", "/api/login", map[string]string{"password": testPW}, from("10.0.0.9")), 200, "")
	waitGoroutines(t, base)
}

// TestVerifySlotWaitBounded: with every argon2id slot busy a login waits at
// most VerifyWait, then gets 429 without counting as a failure.
func TestVerifySlotWaitBounded(t *testing.T) {
	ts := newTS(t, true, func(c *Config) { c.VerifySlots = 1; c.VerifyWait = 50 * time.Millisecond })
	ts.srv.verify <- struct{}{} // occupy the only slot
	t0 := time.Now()
	want(t, ts.req("POST", "/api/login", map[string]string{"password": testPW}), 429, "busy")
	if d := time.Since(t0); d < 50*time.Millisecond || d > 2*time.Second {
		t.Fatalf("waited %v", d)
	}
	<-ts.srv.verify
	if ts.srv.lim.inFlight() != 0 {
		t.Fatal("reservation not released")
	}
	for i := 0; i < 4; i++ { // the refusal was not a failure: 4 more still unlocked
		want(t, ts.req("POST", "/api/login", map[string]string{"password": "wrong password!!"}), 401, "bad_password")
	}
	ts.login()
}

func waitGoroutines(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= base+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines did not settle: %d, started with %d", n, base)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSessionExpiryAndLogout(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	ts.clk.add(29 * time.Minute)
	want(t, ts.req("GET", "/api/session", nil), 200, "") // refreshes idle
	ts.clk.add(29 * time.Minute)
	want(t, ts.req("GET", "/api/devices", nil), 200, "")
	ts.clk.add(31 * time.Minute)
	want(t, ts.req("GET", "/api/devices", nil), 401, "unauthenticated") // idle

	ts.login()
	for i := 0; i < 12*3; i++ { // active every 20 min up to the absolute limit
		ts.clk.add(20 * time.Minute)
		w := ts.req("GET", "/api/devices", nil)
		if i < 12*3-1 {
			want(t, w, 200, "")
		} else {
			want(t, w, 401, "unauthenticated")
		}
	}

	ts.login()
	old := ts.cookie
	w := ts.req("POST", "/api/logout", nil)
	want(t, w, 204, "")
	if c := w.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
		t.Fatalf("logout cookie %+v", c)
	}
	ts.cookie = old
	want(t, ts.req("GET", "/api/devices", nil), 401, "unauthenticated")
	if ts.srv.sess.count() != 0 {
		t.Fatalf("%d sessions left", ts.srv.sess.count())
	}
}

func TestCSRFOriginHost(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	n := len(ts.st.Devices())
	post := func(mods ...func(*http.Request)) *httptest.ResponseRecorder {
		return ts.req("POST", "/api/devices", map[string]string{"name": "x"}, mods...)
	}
	del := func(k string) func(*http.Request) { return func(r *http.Request) { r.Header.Del(k) } }
	want(t, post(del(CSRFHeader)), 403, "csrf")
	want(t, post(header(CSRFHeader, "0")), 403, "csrf")
	want(t, post(header("Origin", "http://evil.example")), 403, "csrf")
	want(t, post(header("Origin", "null")), 403, "csrf")
	want(t, post(header("Origin", "https://127.0.0.1:7660")), 403, "csrf")
	want(t, post(header("Origin", "http://127.0.0.1:7661")), 403, "csrf")
	want(t, post(header("Origin", "http://127.0.0.1:7660@evil.example")), 403, "csrf")
	want(t, post(del("Origin"), header("Referer", "http://evil.example/x")), 403, "csrf")
	want(t, post(header("Sec-Fetch-Site", "cross-site")), 403, "csrf")
	want(t, post(header("Sec-Fetch-Site", "same-site")), 403, "csrf")
	want(t, post(header("Content-Type", "text/plain")), 415, "content_type")
	want(t, ts.req("POST", "/api/login", map[string]string{"password": testPW}, del(CSRFHeader)), 403, "csrf")
	if len(ts.st.Devices()) != n {
		t.Fatal("a refused request changed state")
	}
	want(t, post(del("Origin"), header("Referer", "http://127.0.0.1:7660/")), 201, "")
	want(t, post(del("Sec-Fetch-Site"), header("Origin", "http://LOCALHOST:7660"), func(r *http.Request) { r.Host = "localhost:7660" },
		header("Content-Type", "application/json; charset=utf-8"), nameBody("y")), 201, "")

	// DNS rebinding: a foreign Host is refused on every path.
	for _, p := range []string{"/", "/app.js", "/api/devices", "/api/login", "/healthz"} {
		w := ts.req("GET", p, nil, func(r *http.Request) { r.Host = "evil.example:7660" })
		want(t, w, 421, "bad_host")
	}
	want(t, ts.req("GET", "/", nil, func(r *http.Request) { r.Host = "127.0.0.1" }), 421, "bad_host")
	want(t, ts.req("GET", "/api/devices", nil, func(r *http.Request) { r.Host = "LocalHost:7660" }), 200, "")
}

func nameBody(n string) func(*http.Request) {
	return func(r *http.Request) {
		b := []byte(`{"name":"` + n + `"}`)
		r.Body = io.NopCloser(bytes.NewReader(b))
		r.ContentLength = int64(len(b))
	}
}

func TestEveryAPIRouteNeedsSession(t *testing.T) {
	ts := newTS(t, true)
	if len(ts.srv.routes) < 15 {
		t.Fatalf("only %d routes registered", len(ts.srv.routes))
	}
	for _, rt := range ts.srv.routes {
		if rt.public {
			if rt.path != "/api/login" && rt.path != "/api/setup" {
				t.Errorf("unexpected public route %s %s", rt.method, rt.path)
			}
			continue
		}
		path := strings.NewReplacer("{id}", "x", "{device}", "d", "{service}", "s", "{product}", "windows-amd64").Replace(rt.path)
		var b any
		if !safeMethod(rt.method) {
			b = map[string]string{}
		}
		w := ts.req(rt.method, path, b)
		if w.Code != 401 {
			t.Errorf("%s %s: %d without a session", rt.method, path, w.Code)
		}
	}
	want(t, ts.req("GET", "/api/nope", nil), 401, "unauthenticated")
	ts.login()
	want(t, ts.req("GET", "/api/nope", nil), 404, "")
}

func TestHeaders(t *testing.T) {
	ts := newTS(t, true)
	for _, p := range []string{"/", "/app.js", "/api/devices", "/lazywolf/admin/", "/lazywolf/app.js", "/lazywolf/api/devices"} {
		w := ts.req("GET", p, nil)
		h := w.Header()
		if !strings.HasPrefix(h.Get("Content-Security-Policy"), "default-src 'self'") || h.Get("X-Frame-Options") != "DENY" || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers %v", p, h)
		}
		api := p == "/api" || strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/lazywolf/api/")
		if api != (h.Get("Cache-Control") == "no-store") {
			t.Errorf("%s: Cache-Control %q", p, h.Get("Cache-Control"))
		}
	}
	page := ts.req("GET", "/", nil).Body.String()
	js := ts.req("GET", "/app.js", nil).Body.String()
	css := ts.req("GET", "/app.css", nil).Body.String()
	// A bare scheme used for a validated service VIP is not an external
	// dependency. Keep rejecting hard-coded HTTPS hostnames (including
	// split "https:" + "//host" construction) and unsafe markup.
	assets := page + js
	externalURL := regexp.MustCompile(`https?://[^"'[:space:]]`)
	hiddenURL := regexp.MustCompile(`https:['"]\s*\+\s*['"]//`)
	if externalURL.MatchString(assets) || hiddenURL.MatchString(assets) || strings.Contains(page, "<script>") || strings.Contains(js, "innerHTML") {
		t.Fatal("page uses external resources, inline script or innerHTML")
	}
	if !strings.Contains(js, "你的控制台 HTTPS 地址") {
		t.Fatal("agent API base fallback placeholder missing from shipped JS")
	}
	if !strings.Contains(js, "/lazywolf/api") || !strings.Contains(page, "复制接入说明") {
		t.Fatal("shipped JS missing public API prefix or agent skill copy action")
	}
	if !strings.Contains(page, "添加助手") || !strings.Contains(page, `id="tokenScopeAudit"`) ||
		!strings.Contains(page, `<option value="" selected>不允许访问`) || !strings.Contains(page, `value="files_read">仅查看`) ||
		!strings.Contains(page, `value="files_write">查看、修改和删除`) || !strings.Contains(page, "不要发到聊天里") ||
		!strings.Contains(page, `id="tokenReveal">`) || !strings.Contains(page, "已保存，清除显示") {
		t.Fatal("assistant onboarding must explain access and protect the one-time credential")
	}
	if !strings.Contains(js, "PASTE_TOKEN_HERE") {
		t.Fatal("shipped JS missing skill token placeholder")
	}
	if !strings.Contains(js, "禁止在未经用户明确确认的情况下增加、删除或修改任何设备") || strings.Contains(js, "撤销家人设备") {
		t.Fatal("shipped skill missing device add/delete/modify confirmation ban")
	}
	if strings.Contains(js, "这是给云端 agent 阅读的接入说明") || strings.Contains(js, "## 何时使用") {
		t.Fatal("shipped skill text still contains verbose sections")
	}
	if !strings.Contains(js, "/agent/interfaces") || strings.Contains(js, "GET /devices") || strings.Contains(js, "GET /grants") {
		t.Fatal("saved Skill must use discovery without embedding operations")
	}
	catalog, err := json.Marshal(agentInterfacesFor(store.AgentToken{Scopes: []string{store.ScopeControl}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"/devices", "online 布尔值", "3 分钟", "/services", "/grants", "/events", "device_online", "invite_claimed", "grant_add", "grant_remove", "没有离线事件"} {
		if !strings.Contains(string(catalog), word) {
			t.Errorf("live control instructions missing %q", word)
		}
	}
	if !strings.Contains(page, `id="tokenAllServices"`) || !strings.Contains(page, `id="tokenAllDevices"`) || !strings.Contains(js, "仅应用：") || !strings.Contains(js, "仅设备：") {
		t.Fatal("admin UI missing control-token allowlist wording")
	}
	for _, label := range []string{"指定设备", "普通应用", `id="tokenNoServices"`, `id="tokenLimitServices"`, `id="tokenAllFolders"`, `id="tokenLimitFolders"`} {
		if !strings.Contains(page, label) {
			t.Fatalf("missing device, ordinary app or independent folder choice %q", label)
		}
	}
	if !strings.Contains(js, `if ($("tokenDialog")?.open) syncTokenLimitSection()`) {
		t.Fatal("load does not rebuild token allowlists while creating a grant")
	}
	if !strings.Contains(js, "const kept = new Set(checkedLimitIDs(containerId))") || !strings.Contains(js, "if (kept.has(item.id)) input.checked = true") {
		t.Fatal("allowlist rebuild does not preserve already-checked items")
	}
	if !strings.Contains(js, `el("div", "token-row-main")`) || !strings.Contains(js, "row.append(main, auditBox)") || !strings.Contains(js, "此令牌的操作记录") || !strings.Contains(js, "/audit") {
		t.Fatal("token audit records must sit on their own line under the token, not on the button row")
	}
	if !strings.Contains(css, ".token-row{display:flex;flex-direction:column") || !strings.Contains(css, ".token-audit{display:block;width:100%") {
		t.Fatal("token-row CSS must stack the audit block under the button row")
	}
	vis := js[strings.Index(js, `addEventListener("visibilitychange"`):]
	vis = vis[:strings.Index(vis, "});")+3]
	if strings.Contains(vis, "clearTokenSecret") {
		t.Fatal("token skill must not be cleared when switching tabs")
	}
	if !strings.Contains(js, `addEventListener("pagehide"`) || !strings.Contains(js[strings.Index(js, `addEventListener("pagehide"`):], "clearTokenSecret") {
		t.Fatal("token skill must still be cleared when leaving the page")
	}
	want(t, ts.req("POST", "/", nil), 405, "")
}

func TestDevicesAPI(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	s0 := ts.syncCount()
	w := ts.req("POST", "/api/devices", map[string]string{"name": "laptop"})
	want(t, w, 201, "")
	d := body[deviceView](t, w)
	if d.Status != store.StatusPending || d.ID == "" || ts.syncCount() != s0+1 {
		t.Fatalf("created %+v (syncs %d)", d, ts.syncCount())
	}
	want(t, ts.req("POST", "/api/devices", map[string]string{"name": ""}), 400, "invalid")
	want(t, ts.req("POST", "/api/devices", map[string]string{"name": "laptop"}), 400, "invalid")
	want(t, ts.req("POST", "/api/devices", map[string]any{"name": "x", "status": "active"}), 400, "bad_request")
	want(t, ts.req("POST", "/api/devices", `{"name":`), 400, "bad_request")
	want(t, ts.req("POST", "/api/devices", map[string]any{"name": 5}), 400, "bad_request")

	w = ts.req("PATCH", "/api/devices/"+d.ID, map[string]string{"name": "phone"})
	want(t, w, 200, "")
	if body[deviceView](t, w).Name != "phone" {
		t.Fatal("not renamed")
	}
	want(t, ts.req("PATCH", "/api/devices/dev_none", map[string]string{"name": "z"}), 404, "not_found")

	list := body[[]deviceView](t, ts.req("GET", "/api/devices", nil))
	if len(list) != 1 || list[0].Name != "phone" {
		t.Fatalf("list %+v", list)
	}
	s1 := ts.syncCount()
	w = ts.req("POST", "/api/devices/"+d.ID+"/revoke", nil)
	want(t, w, 200, "")
	if body[deviceView](t, w).Status != store.StatusRevoked || ts.syncCount() != s1+1 {
		t.Fatal("revoke did not go through the store")
	}
	want(t, ts.req("POST", "/api/devices/dev_none/revoke", nil), 404, "not_found")
}

func TestServicesAndGrantsAPI(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	w := ts.req("POST", "/api/services", map[string]any{"name": "ssh", "port": 22, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22})
	want(t, w, 201, "")
	sv := body[serviceView](t, w)
	if !sv.VirtualIP.IsValid() || sv.LoginProtect != nil || !sv.StrictRateLimit || !sv.StrictAuto {
		t.Fatalf("auto login_protect %+v", sv)
	}
	if !strings.Contains(w.Body.String(), `"login_protect":null`) {
		t.Fatal("login_protect not shown as null")
	}
	w = ts.req("POST", "/api/services", map[string]any{"name": "web", "virtual_ip": "10.66.67.9", "port": 80, "proto": "tcp", "target_host": "nas.lan", "target_port": 8080, "login_protect": true})
	want(t, w, 201, "")
	web := body[serviceView](t, w)
	if web.VirtualIP != netip.MustParseAddr("10.66.67.9") || !web.StrictRateLimit || web.StrictAuto {
		t.Fatalf("web %+v", web)
	}
	for name, bad := range map[string]map[string]any{
		"proto":     {"name": "a", "port": 1, "proto": "icmp", "target_host": "h", "target_port": 1},
		"port0":     {"name": "a", "port": 0, "proto": "tcp", "target_host": "h", "target_port": 1},
		"host":      {"name": "a", "port": 1, "proto": "tcp", "target_host": "bad host!", "target_port": 1},
		"vip":       {"name": "a", "virtual_ip": "10.66.66.5", "port": 1, "proto": "tcp", "target_host": "h", "target_port": 1},
		"dup name":  {"name": "web", "port": 1, "proto": "tcp", "target_host": "h", "target_port": 1},
		"dup vip":   {"name": "a", "virtual_ip": "10.66.67.9", "port": 80, "proto": "tcp", "target_host": "h", "target_port": 1},
		"port type": {"name": "a", "port": 70000, "proto": "tcp", "target_host": "h", "target_port": 1},
	} {
		w := ts.req("POST", "/api/services", bad)
		if w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	w = ts.req("PUT", "/api/services/"+sv.ID, map[string]any{"name": "ssh", "port": 2222, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22, "login_protect": false})
	want(t, w, 200, "")
	up := body[serviceView](t, w)
	if up.Port != 2222 || up.VirtualIP != sv.VirtualIP || up.StrictRateLimit || up.StrictAuto {
		t.Fatalf("update %+v", up)
	}
	want(t, ts.req("PUT", "/api/services/svc_none", map[string]any{"name": "q", "port": 1, "proto": "tcp", "target_host": "h", "target_port": 1}), 404, "not_found")
	want(t, ts.req("PUT", "/api/services/"+sv.ID, map[string]any{"name": "ssh", "port": 1, "proto": "udp", "target_host": "", "target_port": 1}), 400, "invalid")

	dev := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "laptop"}))
	want(t, ts.req("PUT", "/api/grants/"+dev.ID+"/"+sv.ID, nil), 204, "")
	want(t, ts.req("PUT", "/api/grants/"+dev.ID+"/"+web.ID, nil), 204, "")
	want(t, ts.req("PUT", "/api/grants/"+dev.ID+"/svc_none", nil), 404, "not_found")
	want(t, ts.req("PUT", "/api/grants/dev_none/"+sv.ID, nil), 404, "not_found")
	if g := body[[]store.Grant](t, ts.req("GET", "/api/grants", nil)); len(g) != 2 {
		t.Fatalf("grants %+v", g)
	}
	want(t, ts.req("DELETE", "/api/grants/"+dev.ID+"/"+web.ID, nil), 204, "")
	want(t, ts.req("DELETE", "/api/services/"+sv.ID, nil), 204, "")
	want(t, ts.req("DELETE", "/api/services/"+sv.ID, nil), 404, "not_found")
	if g := body[[]store.Grant](t, ts.req("GET", "/api/grants", nil)); len(g) != 0 {
		t.Fatalf("grants after delete %+v", g)
	}
	want(t, ts.req("POST", "/api/devices/"+dev.ID+"/revoke", nil), 200, "")
	want(t, ts.req("PUT", "/api/grants/"+dev.ID+"/"+web.ID, nil), 400, "invalid")
	if l := body[[]serviceView](t, ts.req("GET", "/api/services", nil)); len(l) != 1 || l[0].Name != "web" {
		t.Fatalf("services %+v", l)
	}
}

func TestServiceDescriptionAPI(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	w := ts.req("POST", "/api/services", map[string]any{"name": "相册", "description": "家庭照片和视频备份", "port": 8080, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 8080})
	want(t, w, 201, "")
	sv := body[serviceView](t, w)
	if sv.Description != "家庭照片和视频备份" {
		t.Fatalf("created description %q", sv.Description)
	}
	w = ts.req("PUT", "/api/services/"+sv.ID, map[string]any{"name": "相册", "description": "新的介绍", "port": 8080, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 8080})
	want(t, w, 200, "")
	if up := body[serviceView](t, w); up.Description != "新的介绍" {
		t.Fatalf("updated description %q", up.Description)
	}
	// An older console omits the field: keep the stored summary.
	w = ts.req("PUT", "/api/services/"+sv.ID, map[string]any{"name": "相册", "port": 8080, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 8080})
	want(t, w, 200, "")
	if up := body[serviceView](t, w); up.Description != "新的介绍" {
		t.Fatalf("omitted description was cleared: %q", up.Description)
	}
	for _, bad := range []string{" 前导空格", "换\n行", strings.Repeat("长", 121)} {
		want(t, ts.req("PUT", "/api/services/"+sv.ID+"/description", map[string]any{"description": bad}), 400, "invalid")
	}
	want(t, ts.req("PUT", "/api/services/svc_none/description", map[string]any{"description": "x"}), 404, "not_found")
	want(t, ts.req("PUT", "/api/services/"+sv.ID+"/description", map[string]any{"description": ""}), 200, "")
	window, err := ts.st.AddService(store.Service{Kind: store.KindBrowser, Name: "home", TargetHost: "127.0.0.1", TargetPort: 8123, Port: 80, Proto: store.TCP})
	if err != nil {
		t.Fatal(err)
	}
	want(t, ts.req("PUT", "/api/services/"+window.ID+"/description", map[string]any{"description": "家里的书架"}), 200, "")
	if got, _ := ts.st.Service(window.ID); got.Description != "家里的书架" || !got.IsBrowser() || got.TargetPort != 8123 {
		t.Fatalf("window description update changed other fields: %+v", got)
	}
}

func TestSettingsPendingRestart(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	v := body[settingsView](t, ts.req("GET", "/api/settings", nil))
	if len(v.PendingRestart) != 0 || v.Saved != v.Running {
		t.Fatalf("initial %+v", v)
	}
	next := v.Saved
	next.MTU = 1420
	next.ListenPort = 51999
	w := ts.req("PUT", "/api/settings", next)
	want(t, w, 200, "")
	if p := body[settingsView](t, w).PendingRestart; fmt.Sprint(p) != "[listen_port mtu]" {
		t.Fatalf("pending %v", p)
	}
	for i := 0; i < 2; i++ { // stays until restart
		if p := body[settingsView](t, ts.req("GET", "/api/settings", nil)).PendingRestart; fmt.Sprint(p) != "[listen_port mtu]" {
			t.Fatalf("pending later %v", p)
		}
	}
	bad := next
	bad.MTU = 9000
	want(t, ts.req("PUT", "/api/settings", bad), 400, "invalid")
	bad = next
	bad.ServiceCIDR = bad.DeviceCIDR
	want(t, ts.req("PUT", "/api/settings", bad), 400, "invalid")
	want(t, ts.req("PUT", "/api/settings", map[string]any{"mtu": 1400, "extra": 1}), 400, "bad_request")
	if ts.st.Settings() != next {
		t.Fatal("invalid settings were saved")
	}
	ts.rt.mu.Lock()
	ts.rt.running = next // "restart"
	ts.rt.mu.Unlock()
	if p := body[settingsView](t, ts.req("GET", "/api/settings", nil)).PendingRestart; len(p) != 0 {
		t.Fatalf("after restart %v", p)
	}
	w = ts.req("PUT", "/api/settings", v.Saved) // back to the old values: pending again
	if p := body[settingsView](t, w).PendingRestart; fmt.Sprint(p) != "[listen_port mtu]" {
		t.Fatalf("revert %v", p)
	}
}

func TestStatus(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	d, err := ts.st.AddDeviceForPurpose("a", "home")
	if err != nil {
		t.Fatal(err)
	}
	priv, pub := newPub(t)
	defer priv.Zero()
	if err := ts.st.ActivateDevice(d.ID, pub.String()); err != nil {
		t.Fatal(err)
	}
	hs := ts.clk.now().Add(-time.Minute)
	old := ts.clk.now().Add(-time.Hour)
	ts.rt.status = RuntimeStatus{ListenPort: 51888, Flows: 3, Peers: []PeerStatus{
		{DeviceID: d.ID, Name: "a", TunnelIP: "10.66.66.2", LastHandshake: &hs, Flows: 3},
		{DeviceID: "dev_b", Name: "b", TunnelIP: "10.66.66.3", LastHandshake: &old},
		{DeviceID: "dev_c", Name: "c", TunnelIP: "10.66.66.4"},
	}}
	// Online now follows open authenticated streams, not handshake recency.
	ts.srv.streamOpened(d.ID)
	defer ts.srv.streamClosed(d.ID)
	m := body[map[string]any](t, ts.req("GET", "/api/status", nil))
	if m["peers"] != 3.0 || m["peers_handshaked"] != 2.0 || m["peers_online"] != 1.0 || m["flows"] != 3.0 || m["listen_port"] != 51888.0 {
		t.Fatalf("status %v", m)
	}
}

func TestStatusRateWarningsRequireSessionAndExposeOnlyPublicFields(t *testing.T) {
	ts := newTS(t, true)
	ts.rt.status.RateWarnings = []RateWarning{{At: ts.clk.now(), DeviceName: "my device", ServiceName: "remote desktop", CooldownSeconds: 300}}
	want(t, ts.req("GET", "/api/status", nil), 401, "unauthenticated")
	ts.login()
	w := ts.req("GET", "/api/status", nil)
	want(t, w, 200, "")
	var response struct {
		Warnings []map[string]any `json:"rate_warnings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Warnings) != 1 || len(response.Warnings[0]) != 4 || response.Warnings[0]["device_name"] != "my device" || response.Warnings[0]["service_name"] != "remote desktop" || response.Warnings[0]["at"] == nil || response.Warnings[0]["cooldown_seconds"] != 300.0 {
		t.Fatalf("unexpected warning fields: %+v", response.Warnings)
	}
	ts.rt.status.RateWarnings = nil
	response.Warnings = nil
	w = ts.req("GET", "/api/status", nil)
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Warnings == nil || len(response.Warnings) != 0 {
		t.Fatalf("empty warnings should be an array: %s, %v", w.Body.String(), err)
	}
}

// The admin password never reaches the log, state.json, secrets.dpapi or
// any response, whether right or wrong.
func TestPasswordNeverLeaks(t *testing.T) {
	ts := newTS(t, true)
	wrong := "wrong-but-memorable-secret"
	var out strings.Builder
	out.WriteString(ts.req("POST", "/api/login", map[string]string{"password": wrong}).Body.String())
	out.WriteString(ts.req("POST", "/api/login", `{"password":"`+wrong+`"`).Body.String())
	w := ts.req("POST", "/api/login", map[string]string{"password": testPW})
	out.WriteString(w.Body.String())
	ts.login()
	for _, p := range []string{"/api/status", "/api/settings", "/api/devices", "/api/session"} {
		out.WriteString(ts.req("GET", p, nil).Body.String())
	}
	all := out.String() + ts.logs.String()
	for _, f := range []string{store.FileName, store.SecretsFile} {
		data, _ := os.ReadFile(filepath.Join(ts.dir, f))
		all += string(data)
	}
	for _, secret := range []string{testPW, wrong, ts.st.AdminPasswordHash(), ts.cookie} {
		if strings.Contains(all, secret) {
			t.Fatalf("secret leaked (%d chars)", len(secret))
		}
	}
}

func TestAllowedHosts(t *testing.T) {
	h := AllowedHosts(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 7660}, []string{"wolf.lan", "Wolf2:8080", " "})
	s := fmt.Sprint(h)
	for _, w := range []string{"127.0.0.1:7660", "localhost:7660", "[::1]:7660", "wolf.lan:7660", "Wolf2:8080"} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %s in %v", w, h)
		}
	}
	if strings.Contains(s, " :7660") || len(h) != 6 {
		t.Errorf("hosts %v", h)
	}
	if normalizeHost("LOCALHOST", false) != "localhost:80" || normalizeHost("[::1]:7660", false) != "[::1]:7660" {
		t.Error("normalizeHost")
	}
}

type stoppedTestRuntime struct{ fakeRuntime }

func (*stoppedTestRuntime) Running() bool         { return false }
func (*stoppedTestRuntime) Status() RuntimeStatus { panic("stopped runtime queried") }

func TestStoppedRuntimeStatusAndDevicesDoNotQueryEngine(t *testing.T) {
	rt := &stoppedTestRuntime{}
	ts := newTS(t, true, func(c *Config) { c.Runtime = rt })
	ts.login()
	got := body[map[string]any](t, ts.req(http.MethodGet, "/api/status", nil))
	if got["engine"] != false {
		t.Fatalf("stopped engine shown as running: %v", got["engine"])
	}
	if got["storage_uncertain"] != false {
		t.Fatalf("unexpected storage status: %v", got["storage_uncertain"])
	}
	want(t, ts.req(http.MethodGet, "/api/devices", nil), http.StatusOK, "")
}

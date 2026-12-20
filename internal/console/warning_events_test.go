package console

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/store"
)

// fakeWarningRuntime models the engine's bounded, coalescing signal contract.
type fakeWarningRuntime struct {
	mu       sync.Mutex
	subs     map[chan struct{}]struct{}
	warnings []RateWarning
}

func (f *fakeWarningRuntime) Status() RuntimeStatus           { return RuntimeStatus{} }
func (f *fakeWarningRuntime) RunningSettings() store.Settings { return store.DefaultSettings() }
func (f *fakeWarningRuntime) RateWarnings() []RateWarning {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]RateWarning(nil), f.warnings...)
}
func (f *fakeWarningRuntime) SubscribeRateWarnings() (<-chan struct{}, func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.subs) >= 16 {
		return nil, func() {}
	}
	if f.subs == nil {
		f.subs = map[chan struct{}]struct{}{}
	}
	ch := make(chan struct{}, 1)
	f.subs[ch] = struct{}{}
	var once sync.Once
	return ch, func() { once.Do(func() { f.mu.Lock(); delete(f.subs, ch); f.mu.Unlock() }) }
}
func (f *fakeWarningRuntime) emit(w RateWarning) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.warnings = append([]RateWarning{w}, f.warnings...)
	for ch := range f.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
func (f *fakeWarningRuntime) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.subs) }

func streamFixture(t *testing.T, mods ...func(*Config)) (*tsrv, *fakeWarningRuntime, *httptest.Server) {
	t.Helper()
	mods = append([]func(*Config){func(c *Config) { c.Now = time.Now }}, mods...)
	ts := newTS(t, true, mods...)
	rt := &fakeWarningRuntime{}
	ts.srv.cfg.Runtime = rt
	ts.login()
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), false)] = true
	// Exercise a short equivalent of the production server's read/write
	// deadlines; the event stream must outlive them without heartbeats.
	h.Config.ReadTimeout = 120 * time.Millisecond
	h.Config.WriteTimeout = 120 * time.Millisecond
	h.Start()
	t.Cleanup(func() { ts.srv.Close(); h.CloseClientConnections(); h.Close() })
	return ts, rt, h
}

func TestWarningEventsOutliveHTTPTimeoutAndReconnectDoesNotTouchSession(t *testing.T) {
	ts, rt, srv := streamFixture(t)
	key, ok := tokenKey(ts.cookie)
	if !ok {
		t.Fatal("invalid fixture session")
	}
	_, before, ok := ts.srv.sess.watch(key, true)
	if !ok {
		t.Fatal("missing fixture session")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		resp, rd := openWarningStream(t, srv.URL, ts.cookie, ctx)
		if resp.StatusCode != 200 {
			t.Fatalf("connect %d: %d", i, resp.StatusCode)
		}
		readWarningEvent(t, rd)
		resp.Body.Close()
		awaitSubscribers(t, rt, 0)
	}
	_, after, ok := ts.srv.sess.watch(key, true)
	if !ok || !after.Equal(before) {
		t.Fatalf("reconnect extended session: %v -> %v", before, after)
	}
	resp, rd := openWarningStream(t, srv.URL, ts.cookie, ctx)
	defer resp.Body.Close()
	readWarningEvent(t, rd)
	time.Sleep(300 * time.Millisecond) // longer than both 120 ms HTTP deadlines
	rt.emit(RateWarning{DeviceName: "after-idle", ServiceName: "fixture"})
	event, data := readWarningEvent(t, rd)
	if event != "warnings" || !strings.Contains(data, "after-idle") {
		t.Fatalf("idle stream: %q %q", event, data)
	}
}

func TestWarningEventsTLSOutlivesWriteTimeoutAndLogout(t *testing.T) {
	ts := newTS(t, true, func(c *Config) { c.Now = time.Now; c.TLS = true })
	rt := &fakeWarningRuntime{}
	ts.srv.cfg.Runtime = rt
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), true)] = true
	h.Config.ReadTimeout = 120 * time.Millisecond
	h.Config.WriteTimeout = 120 * time.Millisecond
	h.StartTLS() // httptest's synthetic certificate; no production data or listener
	t.Cleanup(func() { ts.srv.Close(); h.CloseClientConnections(); h.Close() })
	client := h.Client()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	login, err := http.NewRequestWithContext(ctx, "POST", h.URL+"/api/login", strings.NewReader(`{"password":"`+testPW+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	login.Header.Set(CSRFHeader, "1")
	login.Header.Set("Origin", h.URL)
	login.Header.Set("Content-Type", "application/json")
	loginResp, err := client.Do(login)
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != 200 {
		t.Fatalf("TLS login: %d", loginResp.StatusCode)
	}
	var cookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == SessionCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly {
		t.Fatal("TLS session cookie missing required protections")
	}
	request, err := http.NewRequestWithContext(ctx, "GET", h.URL+"/api/warnings/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(cookie)
	stream, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if stream.StatusCode != 200 {
		t.Fatalf("TLS stream: %d", stream.StatusCode)
	}
	reader := bufio.NewReader(stream.Body)
	if event, data := readWarningEvent(t, reader); event != "warnings" || data != "[]" {
		t.Fatalf("initial: %q %q", event, data)
	}
	time.Sleep(300 * time.Millisecond) // exceeds both 120 ms server deadlines
	rt.emit(RateWarning{DeviceName: "tls-device", ServiceName: "desktop", CooldownSeconds: 300})
	if event, data := readWarningEvent(t, reader); event != "warnings" || !strings.Contains(data, "tls-device") {
		t.Fatalf("TLS update: %q %q", event, data)
	}
	logout, err := http.NewRequestWithContext(ctx, "POST", h.URL+"/api/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	logout.AddCookie(cookie)
	logout.Header.Set(CSRFHeader, "1")
	logout.Header.Set("Origin", h.URL)
	logoutResp, err := client.Do(logout)
	if err != nil {
		t.Fatal(err)
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != 204 {
		t.Fatalf("TLS logout: %d", logoutResp.StatusCode)
	}
	if event, data := readWarningEvent(t, reader); event != "session" || data != "expired" {
		t.Fatalf("TLS logout stream: %q %q", event, data)
	}
	awaitSubscribers(t, rt, 0)
}

func TestWarningEventsSessionEvictionClosesExistingStream(t *testing.T) {
	ts, rt, srv := streamFixture(t, func(c *Config) { c.MaxSessions = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, rd := openWarningStream(t, srv.URL, ts.cookie, ctx)
	defer resp.Body.Close()
	readWarningEvent(t, rd)
	// Login replaces the sole allowed session without depending on the
	// existing stream to perform another request.
	if _, err := ts.srv.sess.create("", false, ts.st.AdminPasswordHash()); err != nil {
		t.Fatal(err)
	}
	event, _ := readWarningEvent(t, rd)
	if event != "session" {
		t.Fatalf("eviction event: %q", event)
	}
	awaitSubscribers(t, rt, 0)
}

func openWarningStream(t *testing.T, url, cookie string, ctx context.Context) (*http.Response, *bufio.Reader) {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, "GET", url+"/api/warnings/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return resp, bufio.NewReader(resp.Body)
}

func readWarningEvent(t *testing.T, reader *bufio.Reader) (string, string) {
	t.Helper()
	var event, data string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("stream read: %v", err)
		}
		if line == "\n" {
			return event, data
		}
		if strings.HasPrefix(line, "event: ") {
			event = strings.TrimSpace(strings.TrimPrefix(line, "event: "))
		}
		if strings.HasPrefix(line, "data: ") {
			data = strings.TrimSpace(strings.TrimPrefix(line, "data: "))
		}
	}
}

func awaitSubscribers(t *testing.T, f *fakeWarningRuntime, want int) {
	t.Helper()
	end := time.Now().Add(2 * time.Second)
	for time.Now().Before(end) {
		if f.count() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("subscribers=%d, want %d", f.count(), want)
}

func TestWarningEventsAuthOriginSnapshotUpdateAndLogout(t *testing.T) {
	ts, rt, srv := streamFixture(t)
	// Absent cookie and cross-origin streams are rejected before subscribing.
	resp, err := http.Get(srv.URL + "/api/warnings/events")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("unauthenticated: %d", resp.StatusCode)
	}
	for _, header := range []string{"Origin", "Referer", "Sec-Fetch-Site"} {
		v := "http://evil.invalid/"
		if header == "Sec-Fetch-Site" {
			v = "cross-site"
		}
		w := ts.req("GET", "/api/warnings/events", nil, func(r *http.Request) { r.Header.Set(header, v) })
		want(t, w, 403, "forbidden")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, rd := openWarningStream(t, srv.URL, ts.cookie, ctx)
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: %d", resp.StatusCode)
	}
	event, data := readWarningEvent(t, rd)
	if event != "warnings" || data != "[]" {
		t.Fatalf("initial: %q %q", event, data)
	}
	rt.emit(RateWarning{At: time.Now().UTC(), DeviceName: "phone", ServiceName: "desktop", CooldownSeconds: 300})
	event, data = readWarningEvent(t, rd)
	var warnings []RateWarning
	if event != "warnings" || json.Unmarshal([]byte(data), &warnings) != nil || len(warnings) != 1 || warnings[0].DeviceName != "phone" {
		t.Fatalf("update: %q %q", event, data)
	}
	want(t, ts.req("POST", "/api/logout", nil), 204, "")
	event, data = readWarningEvent(t, rd)
	if event != "session" || data != "expired" {
		t.Fatalf("logout: %q %q", event, data)
	}
	awaitSubscribers(t, rt, 0)
}

func TestWarningEventsExpiryDoesNotTouchIdleAndHonorsAbsolute(t *testing.T) {
	for _, tc := range []struct {
		name      string
		idle, max time.Duration
	}{{"idle", 140 * time.Millisecond, time.Second}, {"absolute", time.Second, 140 * time.Millisecond}} {
		t.Run(tc.name, func(t *testing.T) {
			ts, rt, srv := streamFixture(t, func(c *Config) { c.SessionIdle = tc.idle; c.SessionMax = tc.max })
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			resp, rd := openWarningStream(t, srv.URL, ts.cookie, ctx)
			defer resp.Body.Close()
			readWarningEvent(t, rd)
			for i := 0; i < 3; i++ {
				rt.emit(RateWarning{DeviceName: "d"})
			}
			for {
				event, _ := readWarningEvent(t, rd)
				if event == "session" {
					break
				}
			}
			awaitSubscribers(t, rt, 0)
			want(t, ts.req("GET", "/api/status", nil), 401, "unauthenticated")
		})
	}
}

func TestWarningEventsCapacityCancelAndServerClose(t *testing.T) {
	ts, rt, srv := streamFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var bodies []io.ReadCloser
	for i := 0; i < 16; i++ {
		resp, rd := openWarningStream(t, srv.URL, ts.cookie, ctx)
		if resp.StatusCode != 200 {
			t.Fatalf("subscription %d: %d", i, resp.StatusCode)
		}
		readWarningEvent(t, rd)
		bodies = append(bodies, resp.Body)
	}
	resp, _ := openWarningStream(t, srv.URL, ts.cookie, ctx)
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("capacity: %d", resp.StatusCode)
	}
	bodies[0].Close()
	awaitSubscribers(t, rt, 15)
	ts.srv.Close()
	awaitSubscribers(t, rt, 0)
	for _, body := range bodies[1:] {
		body.Close()
	}
}

package console

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/homebrowser"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
	"lazywolf/mobile/lwmobile"
)

func TestHomeWindowRevocationAtWireHeader(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := a.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	revoked := make(chan struct{})
	header := make(chan struct{})
	w := devicecatalog.HostWindowSocket(windowWire{
		Conn: &interruptWindowWire{Conn: a, header: header}, revoked: revoked,
	})
	done := make(chan error, 1)
	go func() { done <- w.WriteMessage([]byte{7}) }()
	select {
	case <-header:
	case <-time.After(time.Second):
		t.Fatal("no header")
	}
	close(revoked)
	var h [2]byte
	if n, err := b.Read(h[:]); err != nil || n != len(h) || h[0] != 0x82 {
		t.Fatal("header was not in flight")
	}
	if err := <-done; !errors.Is(err, homebrowser.ErrRevoked) {
		t.Fatalf("image body accepted after revocation: %v", err)
	}
}

type interruptWindowWire struct {
	net.Conn
	header chan struct{}
}

func (c *interruptWindowWire) Write(b []byte) (int, error) {
	if c.header != nil {
		ch := c.header
		c.header = nil
		// Signal immediately before blocking on the actual pipe write.
		close(ch)
	}
	return c.Conn.Write(b)
}

func addWindow(t *testing.T, ts *tsrv, id, catalog string, port uint16, kind string) store.Service {
	t.Helper()
	want(t, catalogReq(ts, id, catalog, func(r *http.Request) {
		r.Header.Set(devicecatalog.BrowserHeader, "1")
		if kind == store.KindDynamicBrowser || kind == store.KindDashboard {
			r.Header.Set(devicecatalog.DynamicHeader, "1")
		}
		if kind == store.KindDashboard {
			r.Header.Set(devicecatalog.DashboardHeader, "1")
		}
	}), http.StatusOK, "")
	sv, err := ts.st.AddServiceWithGrants(store.Service{
		Name: "Test window", Kind: kind, Proto: store.TCP, Port: 80,
		TargetHost: "127.0.0.1", TargetPort: port,
	}, "", []string{id})
	if err != nil {
		t.Fatal(err)
	}
	return sv
}

func TestHomeWindowDedicatedAuthorization(t *testing.T) {
	ts, device, catalog := catalogFixture(t)
	sv := addWindow(t, ts, device.ID, catalog, 8123, store.KindBrowser)
	psk, err := ts.st.DevicePSK(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	token, err := devicecatalog.DeriveWindowToken(psk, ts.st.ServerPublicKey(), device.ID, sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	auth := base64.RawURLEncoding.EncodeToString(token[:])
	want(t, catalogReq(ts, device.ID, auth), http.StatusUnauthorized, "device_unauthorized")

	check := func(want int, mod func(*http.Request)) {
		t.Helper()
		req := httptest.NewRequest("GET", "https://127.0.0.1:7660"+devicecatalog.WindowPath, nil)
		req.Header.Set(devicecatalog.DeviceHeader, device.ID)
		req.Header.Set(devicecatalog.WindowService, sv.ID)
		req.Header.Set(devicecatalog.WindowViewport, "390x780")
		req.Header.Set("Authorization", "Bearer "+auth)
		mod(req)
		w := httptest.NewRecorder()
		ts.srv.Handler().ServeHTTP(w, req)
		if w.Code != want || strings.Contains(w.Body.String(), auth) || strings.Contains(ts.logs.String(), auth) {
			t.Fatalf("unsafe window response, status %d want %d", w.Code, want)
		}
	}
	check(426, func(r *http.Request) {})
	check(403, func(r *http.Request) { r.Header.Set("Cookie", "lazywolf_session=unused") })
	check(403, func(r *http.Request) { r.TLS = nil })
	check(403, func(r *http.Request) { r.Header.Set("Origin", "https://example.invalid") })
	check(400, func(r *http.Request) { r.URL.RawQuery = "id=invalid" })
	check(400, func(r *http.Request) { r.Header.Set(devicecatalog.WindowViewport, "1920x1920") })
	check(400, func(r *http.Request) { r.Header.Add(devicecatalog.WindowService, sv.ID) })
	check(401, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+catalog) })
	check(401, func(r *http.Request) { r.Header.Set(devicecatalog.WindowService, "svc_fedcba0123456789") })
	if err := ts.st.RemoveGrant(device.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	check(401, func(r *http.Request) {})
}

func TestHomeWindowCleanupHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts, d, catalog := catalogFixture(t)
		defer ts.srv.Close()
		sv := addWindow(t, ts, d.ID, catalog, 8123, store.KindBrowser)
		psk, err := ts.st.DevicePSK(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer psk.Zero()
		token, err := devicecatalog.DeriveWindowToken(psk, ts.st.ServerPublicKey(), d.ID, sv.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(token[:])
		// Deliberately omit Upgrade. A 426 means the new request made it
		// all the way to the handshake, without needing a real renderer.
		request := func(ctx context.Context) *httptest.ResponseRecorder {
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1:7660"+devicecatalog.WindowPath, nil)
			r.Header.Set(devicecatalog.DeviceHeader, d.ID)
			r.Header.Set(devicecatalog.WindowService, sv.ID)
			r.Header.Set(devicecatalog.WindowViewport, "390x780")
			r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
			r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(make([]byte, 16)))
			w := httptest.NewRecorder()
			ts.srv.openDeviceWindow(w, r, false, nil, func() bool { return true })
			return w
		}
		busy := func(wait time.Duration) {
			t.Helper()
			start := time.Now()
			w := request(context.Background())
			if w.Code != http.StatusConflict || w.Header().Get("Retry-After") != "2" || time.Since(start) != wait {
				t.Fatalf("busy status %d, retry %q, waited %v", w.Code, w.Header().Get("Retry-After"), time.Since(start))
			}
		}
		waiter := func(ctx context.Context) <-chan *httptest.ResponseRecorder {
			t.Helper()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- request(ctx) }()
			synctest.Wait()
			select {
			case w := <-done:
				t.Fatalf("request finished before cleanup with %d", w.Code)
			default:
			}
			return done
		}
		pool := &ts.srv.windows
		drain := func(slot *windowSlot) {
			t.Helper()
			a, b := net.Pipe()
			defer b.Close()
			if err := (windowWire{Conn: a, slot: slot}).Close(); err != nil {
				t.Fatal(err)
			}
		}
		old := pool.reserve(d.ID)
		defer pool.reserve("other1").release()
		defer pool.reserve("other2").release()
		busy(0) // An active window cannot be displaced.
		drain(old)
		busy(windowCleanupWait)
		ctx, cancel := context.WithCancel(context.Background())
		canceled := waiter(ctx)
		cancel()
		if w := <-canceled; w.Body.Len() != 0 {
			t.Fatal("wrote to a canceled request")
		}
		next := waiter(context.Background())
		busy(0) // No second waiter.
		if pool.reserve("fourth") != nil {
			t.Fatal("global capacity freed before cleanup")
		}
		old.release()
		if w := <-next; w.Code != http.StatusUpgradeRequired {
			t.Fatalf("replacement did not reach handshake: %d", w.Code)
		}

		old = pool.reserve(d.ID)
		drain(old)
		next = waiter(context.Background())
		if err := ts.st.RemoveGrant(d.ID, sv.ID); err != nil {
			t.Fatal(err)
		}
		if w := <-next; w.Code != http.StatusUnauthorized {
			t.Fatalf("lost grant while waiting: %d", w.Code)
		}
		old.release()
		if slot := pool.reserve(d.ID); slot == nil || slot.ready != nil {
			t.Fatal("revoked waiter leaked a slot")
		} else {
			slot.release()
		}
	})
}

type windowObserver struct {
	frames chan []byte
	closed chan string
}

func (o windowObserver) OnUpdate(b []byte) { o.frames <- b }
func (o windowObserver) OnFrame(b []byte)  { o.frames <- b }
func (o windowObserver) OnClosed(c string) { o.closed <- c }

func (o windowObserver) expectClose(t *testing.T, want string) {
	t.Helper()
	select {
	case code := <-o.closed:
		if code != want {
			t.Fatalf("close %q want %q", code, want)
		}
	case <-o.frames:
		t.Fatal("unexpected image")
	case <-time.After(8 * time.Second):
		t.Fatal("close callback not delivered")
	}
}

func (o windowObserver) expectImage(t *testing.T, red bool) {
	t.Helper()
	select {
	case b := <-o.frames:
		img, err := png.Decode(bytes.NewReader(b))
		if err != nil || img.Bounds() != image.Rect(0, 0, 390, 780) {
			t.Fatal("missing image")
		}
		r, g, bch, _ := img.At(92, 82).RGBA()
		if red && (r < 0xf000 || g > 0xfff || bch > 0xfff) || !red && (g < 0xf000 || r > 0xfff || bch > 0xfff) {
			t.Fatalf("wrong pixel (%x,%x,%x)", r, g, bch)
		}
	case code := <-o.closed:
		t.Fatalf("premature close %q", code)
	case <-time.After(15 * time.Second):
		t.Fatal("image not delivered")
	}
}

type testWindowSurface struct{ tapped bool }

func (s *testWindowSurface) Apply(_ context.Context, in homebrowser.Input) error {
	s.tapped = in.Kind == "tap" && in.X == 90 && in.Y == 90
	return nil
}
func (s *testWindowSurface) Snapshot(context.Context) ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, 390, 780))
	c := color.RGBA{R: 255, A: 255}
	if s.tapped {
		c = color.RGBA{G: 255, A: 255}
	}
	img.SetRGBA(92, 82, c)
	var b bytes.Buffer
	err := png.Encode(&b, img)
	return b.Bytes(), err
}
func (*testWindowSurface) Close() error { return nil }

// Send a page repaint during a pending gesture, not instead of its reply.
type delayedWindow struct {
	testWindowSurface
	changes chan struct{}
	repaint bool
}

func (s *delayedWindow) Changes() <-chan struct{} { return s.changes }
func (s *delayedWindow) Snapshot(ctx context.Context) ([]byte, error) {
	if s.tapped && !s.repaint {
		s.repaint = true
		s.changes <- struct{}{}
		return (&testWindowSurface{}).Snapshot(ctx)
	}
	return s.testWindowSurface.Snapshot(ctx)
}

type repaintObserver struct {
	windowObserver
	updates chan []byte
}

func (o repaintObserver) OnUpdate(b []byte) { o.updates <- b }

func TestHomeWindowMobileDynamicOverPinnedTLS(t *testing.T) {
	testWindowRoundTrip(t, false, store.KindDynamicBrowser)
}

func TestDashboardMobileOverPinnedTLS(t *testing.T) {
	testWindowRoundTrip(t, false, store.KindDashboard)
}

func TestHomeWindowMobileOverPinnedTLS(t *testing.T) {
	testWindowRoundTrip(t, false, store.KindBrowser)
}

func TestHomeWindowMobileRealSurface(t *testing.T) {
	if runtime.GOOS != "windows" || os.Getenv("LAZYWOLF_BROWSER_FIXTURES") != "1" {
		t.Skip("requires opt-in Windows headless browser")
	}
	testWindowRoundTrip(t, true, store.KindBrowser)
}

func testWindowRoundTrip(t *testing.T, real bool, kind string) {
	ts, d, catalog := catalogFixture(t)
	defer ts.srv.Close()
	port := uint16(8123)
	if real {
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><meta name="viewport" content="width=device-width"><body style="background:red"><script>document.addEventListener('click',()=>document.body.style.background='lime')</script>`))
		}))
		defer app.Close()
		port = uint16(app.Listener.Addr().(*net.TCPAddr).Port)
	}
	dynamic := kind != store.KindBrowser
	sv := addWindow(t, ts, d.ID, catalog, port, kind)
	var handlers sync.WaitGroup
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		if r.URL.Path != devicecatalog.PublicAPIPrefix+devicecatalog.WindowPath {
			t.Error("did not use configured mount")
			w.WriteHeader(404)
			return
		}
		if real {
			ts.srv.Handler().ServeHTTP(w, r)
			return
		}
		open := func(_ context.Context, p homebrowser.Policy, _ homebrowser.Viewport) (homebrowser.Surface, error) {
			if p.Dynamic() != dynamic || p.Dashboard() != (kind == store.KindDashboard) {
				t.Error("unexpected browser policy")
			}
			if dynamic {
				return &delayedWindow{changes: make(chan struct{}, 1)}, nil
			}
			return &testWindowSurface{}, nil
		}
		ts.srv.openDeviceWindow(w, r, false, open, func() bool { return true })
	}))
	ts.srv.hosts[server.Listener.Addr().String()] = true
	server.StartTLS()
	// httptest.Server.Close does not join upgraded sockets. Even a failed
	// first frame must finish renderer cleanup before this test binary exits.
	closeServer := sync.OnceFunc(func() {
		server.Close()
		done := make(chan struct{})
		go func() { handlers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("window handler did not release renderer")
		}
	})
	t.Cleanup(closeServer)
	raw, err := json.Marshal(map[string]any{
		"schema": 1, "name": "home", "device_id": d.ID, "catalog_version": 1,
		"api_prefix": devicecatalog.PublicAPIPrefix, "address": d.TunnelIP.String(),
		"console_origin": server.URL, "console_spki_sha256": tlspin.Of(server.Certificate()).String(),
		"mtu": 1420, "server_public_key": ts.st.ServerPublicKey().String(),
		"preshared_key": true, "allowed_ips": []string{"10.66.66.1/32", "10.66.67.0/24"},
		"endpoints": []string{"vpn.example.com:51820"},
	})
	if err != nil {
		t.Fatal(err)
	}
	updates := make(chan []byte, 2)
	start := func() (*lwmobile.HomeWindow, windowObserver) {
		t.Helper()
		key, err := ts.st.DevicePSK(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer key.Zero()
		ob := windowObserver{make(chan []byte, 2), make(chan string, 1)}
		win, err := lwmobile.OpenHomeWindow(string(raw), key[:], sv.ID, 390, 780, repaintObserver{ob, updates})
		if err != nil || !key.IsZero() {
			t.Fatalf("mobile open or key cleanup failed: %v", err)
		}
		t.Cleanup(win.Close)
		return win, ob
	}
	window, ob := start()
	defer window.Close()
	ob.expectImage(t, true)
	_, busy := start()
	busy.expectClose(t, "busy")
	if window.Send(`{"kind":"tap","x":390,"y":90}`) == nil {
		t.Fatal("out-of-bounds input accepted")
	}
	if kind == store.KindDashboard {
		if err := window.Send(`{"kind":"scroll","x":90,"y":90,"delta":30}`); err != nil {
			t.Fatal(err)
		}
		ob.expectImage(t, true)
		// A modified client can still write legacy input. The host must
		// close the connection before it reaches the renderer.
		if err := window.Send(`{"kind":"tap","x":90,"y":90}`); err != nil {
			t.Fatal(err)
		}
		ob.expectClose(t, "disconnected")
		return
	}
	if err := window.Send(`{"kind":"tap","x":90,"y":90}`); err != nil {
		t.Fatal(err)
	}
	if dynamic {
		ob.expectImage(t, true)
		windowObserver{updates, ob.closed}.expectImage(t, false)
		if err := window.Send(`{"kind":"tap","x":90,"y":90}`); err != nil {
			t.Fatal(err)
		}
	}
	ob.expectImage(t, false)
	if err := ts.st.RemoveGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	ob.expectClose(t, "disconnected")
	_, denied := start()
	denied.expectClose(t, "denied")
	closeServer()
	if slot := ts.srv.windows.reserve(d.ID); slot == nil || slot.ready != nil {
		t.Fatal("stale window slot")
	} else {
		slot.release()
	}
}

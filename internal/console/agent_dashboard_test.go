package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/homebrowser"
	"lazywolf/internal/store"
)

type snapshotSurface struct {
	capture func(context.Context) ([]byte, error)
	closed  bool
	cleanup error
}

func (*snapshotSurface) Apply(context.Context, homebrowser.Input) error {
	panic("snapshot accepted input")
}
func (v *snapshotSurface) Snapshot(ctx context.Context) ([]byte, error) { return v.capture(ctx) }
func (v *snapshotSurface) Close() error                                 { v.closed = true; return v.cleanup }

func TestAgentDashboardCleanup(t *testing.T) {
	p, err := homebrowser.NewDashboardPolicy("http://127.0.0.1:8080/")
	if err != nil {
		t.Fatal(err)
	}
	for _, partial := range []bool{false, true} {
		view := &snapshotSurface{cleanup: io.ErrClosedPipe}
		data, err := homebrowser.DashboardPNG(t.Context(), p, func(_ context.Context, _ homebrowser.Policy, v homebrowser.Viewport) (homebrowser.Surface, error) {
			if partial {
				return view, io.ErrUnexpectedEOF
			}
			view.capture = func(context.Context) ([]byte, error) {
				var b bytes.Buffer
				err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, v.Width, v.Height)))
				return b.Bytes(), err
			}
			return view, nil
		})
		if err == nil || !view.closed || len(data) != 0 {
			t.Fatal("unreleased renderer or image returned after cleanup failed")
		}
	}
}

type revokeOnWrite struct {
	*httptest.ResponseRecorder
	revoked     chan struct{}
	interrupted chan struct{}
}

func (w *revokeOnWrite) SetWriteDeadline(at time.Time) error {
	if !at.After(time.Now()) {
		close(w.interrupted)
	}
	return nil
}

func (w *revokeOnWrite) Write(data []byte) (int, error) {
	close(w.revoked)
	select {
	case <-w.interrupted:
		return len(data), nil
	case <-time.After(2 * time.Second):
		return 0, io.ErrClosedPipe
	}
}

func TestAgentDashboardRevokeDuringFinalWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	w := &revokeOnWrite{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	current := func() bool {
		select {
		case <-w.revoked:
			return false
		default:
			return true
		}
	}
	if sendDashboardPNG(ctx, w, w.revoked, []byte("final bytes"), current) {
		t.Fatal("revoked write reported success")
	}
	select {
	case <-w.interrupted:
	default:
		t.Fatal("blocked write not interrupted")
	}
}

func snapshotTestBoard(t *testing.T, ts *tsrv, port uint16, pin string) store.Service {
	t.Helper()
	app, err := ts.st.AddService(store.Service{Name: "Dashboard" + strconv.Itoa(int(port)), Kind: store.KindDashboard, Proto: store.TCP, Port: 80,
		TargetHost: "127.0.0.1", TargetPort: port, BrowserHTTPS: pin != "", BrowserCertSHA256: pin})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func snapshotToken(t *testing.T, ts *tsrv, app store.Service) agentTokenView {
	t.Helper()
	ts.st.SetClock(ts.clk.now)
	ts.login()
	req := createAgentTokenReq{Name: "Dash", Scopes: []string{store.ScopeDashboardSnapshot}, AppAccess: store.AppAccessNone,
		DashboardChecks: []string{app.ID + "/" + app.ApprovalKey()}}
	w := ts.req("POST", "/api/tokens", req)
	want(t, w, 200, "")
	tok := body[agentTokenView](t, w)
	if tok.Token == "" || len(tok.DashboardChecks) != 1 || tok.DashboardChecks[0] != req.DashboardChecks[0] || tok.AppAccess != store.AppAccessNone {
		t.Fatal("lost dashboard permission")
	}
	return tok
}

func snapshotBearer(secret string) func(*http.Request) {
	return func(r *http.Request) { bearer(secret)(r); r.TLS = &tls.ConnectionState{} }
}

func TestAgentDashboardAccess(t *testing.T) {
	var records []audit.AuditEvent
	ts := newTS(t, true, withAudit(&records))
	defer ts.srv.Close()
	pin := strings.Repeat("a", 64)
	board := snapshotTestBoard(t, ts, 8041, pin)
	other := snapshotTestBoard(t, ts, 8042, "")
	tok := snapshotToken(t, ts, board)
	auth := snapshotBearer(tok.Token)
	post := agentDashboardsPath + "/" + board.ID + "/snapshot"
	_, legacy := createToken(t, ts, "old", []string{store.ScopeRead, store.ScopeControl, store.ScopeFilesRead})
	ts.srv.openDashboard = func(context.Context, homebrowser.Policy, homebrowser.Viewport) (homebrowser.Surface, error) {
		t.Fatal("unexpected renderer launch")
		return nil, nil
	}
	for _, op := range []func(*http.Request){snapshotBearer(legacy), bearer(tok.Token)} {
		want(t, ts.req("GET", agentDashboardsPath, nil, op), 403, "forbidden")
		want(t, ts.req("POST", post, nil, op), 403, "forbidden")
	}
	want(t, ts.req("POST", post, nil), 403, "forbidden")
	for _, p := range []string{"/api/services", "/api/devices", "/api/grants", "/api/folder-apps", post} {
		want(t, ts.req("GET", p, nil, auth), 403, "forbidden")
	}
	want(t, ts.req("POST", agentDashboardsPath+"/"+other.ID+"/snapshot", nil, auth), 403, "forbidden")
	want(t, ts.req("POST", post+"?url=https://example.test", nil, auth), 400, "invalid")
	want(t, ts.req("POST", post, map[string]string{"input": "click"}, auth), 400, "invalid")
	want(t, ts.req("POST", strings.Replace(post, "/snapshot", "/input", 1), nil, auth), 403, "forbidden")
	w := ts.req("GET", "/lazywolf"+agentDashboardsPath, nil, auth)
	want(t, w, 200, "")
	if w.Body.String() != `[{"id":"`+board.ID+`","name":"`+board.Name+`"}]`+"\n" {
		t.Fatal("unexpected dashboard discovery output")
	}
	if catalog := ts.req("GET", "/api/agent/interfaces", nil, auth); !strings.Contains(catalog.Body.String(), "/snapshot") || strings.Contains(catalog.Body.String(), board.ID) {
		t.Fatal("invalid discovery")
	}
	var render, closed int
	var last *snapshotSurface
	ts.srv.openDashboard = func(_ context.Context, p homebrowser.Policy, v homebrowser.Viewport) (homebrowser.Surface, error) {
		if p.StartURL() != "https://127.0.0.1:8041/" || p.CertificateSHA256() != pin || !p.Dashboard() || !p.Dynamic() {
			t.Fatal("wrong policy")
		}
		render++
		last = &snapshotSurface{capture: func(ctx context.Context) ([]byte, error) {
			var b bytes.Buffer
			img := image.NewRGBA(image.Rect(0, 0, v.Width, v.Height))
			img.SetRGBA(10, 10, color.RGBA{R: uint8(render), A: 255})
			err := png.Encode(&b, img)
			return b.Bytes(), err
		}}
		return last, nil
	}
	for n := 1; n <= 2; n++ {
		w := ts.req("POST", "/lazywolf"+post, nil, auth)
		if w.Code != 200 || w.Header().Get("Content-Type") != "image/png" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("bad image response %d", w.Code)
		}
		img, err := png.Decode(w.Body)
		if err != nil || img.Bounds().Dx() != 1280 || img.Bounds().Dy() != 720 {
			t.Fatal("bad PNG")
		}
		if r, _, _, _ := img.At(10, 10).RGBA(); r != uint32(n*257) {
			t.Fatal("cached screenshot")
		}
		if last.closed {
			closed++
		}
	}
	if closed != 2 || render != 2 {
		t.Fatal("expected fresh and disposed surfaces")
	}
	if e := records[len(records)-1]; e.ServiceID != board.ID || e.TokenID != tok.ID || e.Action != audit.ActionTokenDashboardSnapshot || e.Outcome != audit.OutcomeSuccess || e.Actor != audit.ActorAgent {
		t.Fatal("missing snapshot audit")
	}
	assertAuditSafe(t, records, tok.Token, tok.ID)
	raw, _ := json.Marshal(records)
	for _, v := range []string{pin, board.TargetHost, "image/png", "Dashboard", board.ApprovalKey()} {
		if bytes.Contains(raw, []byte(v)) {
			t.Fatal("sensitive audit data")
		}
	}
	req := agentPermissionsReq{PermissionKey: tok.PermissionKey, Scopes: []string{store.ScopeRead}, DeviceIDs: []string{}, ServiceIDs: []string{}, FolderIDs: []string{}, AppAccess: store.AppAccessNone}
	want(t, ts.req("PUT", "/api/tokens/"+tok.ID+"/permissions", req), 200, "")
	want(t, ts.req("POST", post, nil, auth), 403, "forbidden")
	if strings.Contains(ts.req("GET", "/api/agent/interfaces", nil, auth).Body.String(), "/snapshot") {
		t.Fatal("stale discovery")
	}
}

func TestAgentDashboardInterrupt(t *testing.T) {
	for _, reason := range []string{"revoke", "site", "expire", "shutdown", "corrupt", "oversized"} {
		t.Run(reason, func(t *testing.T) {
			ts := newTS(t, true)
			defer ts.srv.Close()
			app := snapshotTestBoard(t, ts, 8022, "")
			tok := snapshotToken(t, ts, app)
			post := agentDashboardsPath + "/" + app.ID + "/snapshot"
			auth := snapshotBearer(tok.Token)
			ready := make(chan struct{})
			view := &snapshotSurface{capture: func(ctx context.Context) ([]byte, error) {
				close(ready)
				switch reason {
				case "corrupt":
					return []byte("private marker"), nil
				case "oversized":
					return make([]byte, (4<<20)+1), nil
				case "expire":
					ts.clk.add(366 * 24 * time.Hour)
				default:
					select {
					case <-ctx.Done():
					case <-time.After(3 * time.Second):
						t.Error("capture did not stop")
					}
				}
				return []byte("private marker"), nil
			}}
			ts.srv.openDashboard = func(context.Context, homebrowser.Policy, homebrowser.Viewport) (homebrowser.Surface, error) {
				return view, nil
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- ts.req("POST", post, nil, auth) }()
			select {
			case <-ready:
			case <-time.After(3 * time.Second):
				t.Fatal("capture not reached")
			}
			code := 502
			switch reason {
			case "revoke":
				want(t, ts.req("POST", post, nil, auth), 409, "busy")
				if _, err := ts.st.RevokeAgentToken(tok.ID); err != nil {
					t.Fatal(err)
				}
				code = 401
			case "site":
				_, err := ts.st.UpdateBrowserSite(app.ID, store.BrowserSiteChange{ApprovalKey: app.ApprovalKey(), DeviceIDs: []string{}, TargetHost: "127.0.0.1", TargetPort: 8045})
				if err != nil {
					t.Fatal(err)
				}
				code = 403
			case "expire":
				code = 401
			case "shutdown":
				ts.srv.Close()
			}
			w := <-done
			if !view.closed || w.Code != code || strings.Contains(w.Body.String(), "private marker") || w.Header().Get("Content-Type") == "image/png" {
				t.Fatalf("invalid rejection %d, want %d", w.Code, code)
			}
		})
	}
}

func snapshotSite(t *testing.T, ts *tsrv) store.Service {
	t.Helper()
	page := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected page request")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<!doctype html><body style="background:red"><script>document.body.style.background="lime"</script></body>`)
	}))
	t.Cleanup(page.Close)
	fingerprint := sha256.Sum256(page.Certificate().Raw)
	return snapshotTestBoard(t, ts, uint16(page.Listener.Addr().(*net.TCPAddr).Port), hex.EncodeToString(fingerprint[:]))
}

func TestAgentDashboardRealSurface(t *testing.T) {
	if os.Getenv("LAZYWOLF_BROWSER_FIXTURES") != "1" {
		t.Skip("explicit headless browser fixture only")
	}
	ts := newTS(t, true)
	defer ts.srv.Close()
	board := snapshotSite(t, ts)
	tok := snapshotToken(t, ts, board)
	srv := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[srv.Listener.Addr().String()] = true
	srv.StartTLS()
	defer srv.Close()
	path := srv.URL + "/lazywolf" + agentDashboardsPath + "/" + board.ID + "/snapshot"
	req, err := http.NewRequestWithContext(t.Context(), "POST", path, nil)
	if err != nil {
		t.Fatal(err)
	}
	bearer(tok.Token)(req)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("headless capture HTTP %d", res.StatusCode)
	}
	img, err := png.Decode(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if r, g, b, _ := img.At(110, 110).RGBA(); r != 0 || g != 65535 || b != 0 {
		t.Fatal("dynamic chart was not drawn")
	}
}

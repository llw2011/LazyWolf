package console

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/folderhelper"
	"lazywolf/internal/servicecheck"
	"lazywolf/internal/store"
)

type checkTestRuntime struct {
	Runtime
	peer chan net.Conn
}

func (rt checkTestRuntime) DialFolderHelper(ctx context.Context, id string) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case rt.peer <- b:
		return a, nil
	case <-ctx.Done():
		a.Close()
		b.Close()
		return nil, ctx.Err()
	}
}

func TestDeviceServiceStatuses(t *testing.T) {
	peer := make(chan net.Conn, 1)
	var events []audit.AuditEvent
	ts := newTS(t, true, withAudit(&events), func(c *Config) { c.Runtime = checkTestRuntime{c.Runtime, peer} })
	pc := mustActiveDevice(t, ts.st, "电脑")
	path := "/api/devices/" + pc.ID + "/service-statuses"
	want(t, ts.req("GET", path, nil), 401, "unauthenticated")
	ts.login()
	_, secret, err := ts.st.CreateAgentTokenWithPermissions("助手", []string{store.ScopeRead, store.ScopeServiceStatus}, time.Time{}, nil, nil, nil, pc.ID+"/TermService")
	if err != nil {
		t.Fatal(err)
	}
	// A scoped agent must not be able to preview all five, even with a cookie.
	want(t, ts.req("GET", path, nil, header("Authorization", "Bearer "+secret)), 403, "forbidden")
	want(t, ts.req("GET", "/api/devices/dev_missing/service-statuses", nil), 404, "not_found")
	want(t, ts.req("GET", path+"?service=other", nil), 400, "invalid_check")
	want(t, ts.req("GET", path, "{}"), 400, "invalid_check")
	want(t, ts.req("HEAD", path, nil), 405, "method")

	unknown := map[string]string{"LazyWolfClient": "unknown", "LazyWolf": "unknown", "LazyWolfRelay": "unknown", "TermService": "unknown", "sshd": "unknown"}
	check := func(t *testing.T, w *httptest.ResponseRecorder, expected map[string]string) {
		t.Helper()
		want(t, w, 200, "")
		out := body[map[string]map[string]string](t, w)
		if w.Header().Get("Cache-Control") != "no-store" || len(out) != 1 || !maps.Equal(out["states"], expected) {
			t.Fatal("unexpected preview or non-state data exposed")
		}
	}
	before, syncs := len(events), ts.syncCount()
	check(t, ts.req("GET", path, nil), unknown)
	if len(peer) != 0 {
		t.Fatal("preview dialed a device without an active capability")
	}
	defer ts.srv.beginCheckSession(pc.ID)()
	psk, err := ts.st.DevicePSK(pc.ID)
	if err != nil {
		t.Fatal(err)
	}
	token, err := folderhelper.DeriveCheckToken(psk, ts.st.ServerPublicKey(), pc.ID)
	psk.Zero()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])

	// Only a validated success can mean not_installed. A legacy helper
	// returns 404, and a single service can fail independently with 503.
	for _, tc := range []struct {
		name   string
		states map[string]string
	}{
		{"states", map[string]string{"LazyWolfClient": "running", "LazyWolf": "stopped", "LazyWolfRelay": "not_installed", "TermService": "transition", "sshd": "paused"}},
		{"partial", map[string]string{"LazyWolfClient": "unknown", "LazyWolf": "unknown", "LazyWolfRelay": "not_installed", "TermService": "running", "sshd": "stopped"}},
		{"legacy", unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := make(chan *httptest.ResponseRecorder, 1)
			go func() { reply <- ts.req("GET", "/lazywolf"+path, nil) }()
			var conn net.Conn
			select {
			case conn = <-peer:
			case <-time.After(3 * time.Second):
				t.Fatal("preview did not connect")
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			rd := bufio.NewReader(conn)
			for _, name := range servicecheck.Names() {
				r, err := http.ReadRequest(rd)
				if err != nil {
					t.Fatal(err)
				}
				if r.Method != "GET" || r.RequestURI != servicecheck.Path+name || r.Header.Get(folderhelper.DeviceHeader) != pc.ID ||
					r.Header.Get("Authorization") != folderhelper.Bearer(token) || r.Header.Get("Cookie") != "" ||
					r.Header.Get(folderhelper.RootHeader) != "" || r.ContentLength != 0 {
					t.Fatal("unexpected target, credential or parameters")
				}
				status, data := 200, tc.states[name]
				switch {
				case tc.name == "legacy":
					status, data = 404, "not_installed"
				case tc.name == "partial" && name == "LazyWolfClient":
					data = "running: private diagnostic"
				case tc.name == "partial" && name == "LazyWolf":
					status, data = 503, "not_installed"
				}
				if _, err := fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(data), data); err != nil {
					t.Fatal(err)
				}
				if tc.name == "legacy" {
					break
				}
			}
			select {
			case w := <-reply:
				check(t, w, tc.states)
			case <-time.After(3 * time.Second):
				t.Fatal("preview did not finish on one connection")
			}
		})
	}
	if len(events) != before || ts.syncCount() != syncs {
		t.Fatal("preview produced an audit entry or changed stored permissions")
	}
	if err := ts.st.RevokeDevice(pc.ID); err != nil {
		t.Fatal(err)
	}
	want(t, ts.req("GET", path, nil), 404, "not_found")
}

func TestDeviceServiceStatusesInterrupted(t *testing.T) {
	for _, action := range []string{"revoke", "logout", "cancel"} {
		t.Run(action, func(t *testing.T) {
			peer := make(chan net.Conn, 1)
			ts := newTS(t, true, func(c *Config) { c.Runtime = checkTestRuntime{c.Runtime, peer} })
			ts.srv.checkSlots = make(chan struct{}, 1)
			ts.login()
			pc := mustActiveDevice(t, ts.st, "电脑")
			defer ts.srv.beginCheckSession(pc.ID)()
			path := "/api/devices/" + pc.ID + "/service-statuses"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reply := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				reply <- ts.req("GET", path, nil, func(r *http.Request) { *r = *r.WithContext(ctx) })
			}()
			var conn net.Conn
			select {
			case conn = <-peer:
			case <-time.After(3 * time.Second):
				t.Fatal("preview did not connect")
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
				t.Fatal(err)
			}
			want(t, ts.req("GET", path, nil), 429, "busy")
			code := 200
			switch action {
			case "revoke":
				if err := ts.st.RevokeDevice(pc.ID); err != nil {
					t.Fatal(err)
				}
				code = 404
			case "logout":
				want(t, ts.req("POST", "/api/logout", nil), 204, "")
				code = 401
			case "cancel":
				cancel()
			}
			if action != "cancel" {
				if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nrunning"); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case w := <-reply:
				want(t, w, code, "")
				if strings.Contains(w.Body.String(), "running") || len(ts.srv.checkSlots) != 0 {
					t.Fatal("interrupted preview released results or retained its slot")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("interrupted preview kept checking")
			}
		})
	}
}

func TestServiceCheckWithdrawnBeforeReply(t *testing.T) {
	// Exercise both HTTP revocation (cancels the call) and a direct store
	// change that leaves the request running until the helper responds.
	for _, viaAPI := range []bool{true, false} {
		t.Run(map[bool]string{true: "cancel", false: "recheck"}[viaAPI], func(t *testing.T) {
			peer := make(chan net.Conn, 1)
			ts := newTS(t, true, func(c *Config) { c.Runtime = checkTestRuntime{c.Runtime, peer} })
			ts.login()
			d := mustActiveDevice(t, ts.st, "电脑")
			pair := d.ID + "/TermService"
			tok, secret, err := ts.st.CreateAgentTokenWithPermissions("助手", []string{store.ScopeServiceStatus}, time.Time{}, nil, nil, nil, pair)
			if err != nil {
				t.Fatal(err)
			}
			reply := make(chan *httptest.ResponseRecorder, 1)
			go func() { reply <- ts.req("GET", "/api/service-checks/"+pair, nil, bearer(secret)) }()
			var conn net.Conn
			select {
			case conn = <-peer:
			case <-time.After(3 * time.Second):
				t.Fatal("helper did not receive request")
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			request, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				t.Fatal(err)
			}
			if request.Method != "GET" || request.RequestURI != servicecheck.Path+"TermService" ||
				request.Header.Get(folderhelper.DeviceHeader) != d.ID || request.Header.Get(folderhelper.RootHeader) != "" ||
				request.Header.Get("Authorization") == "" || strings.Contains(request.Header.Get("Authorization"), secret) {
				t.Fatal("unexpected method, target or credential forwarding")
			}
			if viaAPI {
				want(t, ts.req("POST", "/api/tokens/"+tok.ID+"/revoke", nil), 200, "")
			} else {
				if _, err := ts.st.UpdateAgentTokenPermissions(tok.ID, tok.PermissionVersion(), []string{store.ScopeRead}, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nrunning"); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case got := <-reply:
				if (viaAPI && got.Code != 401) || (!viaAPI && got.Code != 403) || strings.Contains(got.Body.String(), "running") {
					t.Fatalf("unexpected result after withdrawal: %d", got.Code)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("withdrawal did not interrupt service check")
			}
		})
	}
}

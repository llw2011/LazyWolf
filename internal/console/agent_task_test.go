package console

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/folderhelper"
	"lazywolf/internal/store"
)

// Route the unmodified helper client and handler through an isolated socket.
type taskRuntime struct {
	Runtime
	device, addr string
}

func (rt *taskRuntime) DialFolderHelper(ctx context.Context, id string) (net.Conn, error) {
	if id != rt.device {
		return nil, errors.New("wrong device")
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp4", rt.addr)
}

func (rt *taskRuntime) serve(t *testing.T, ts *tsrv, query func(string) (string, error)) {
	t.Helper()
	psk, err := ts.st.DevicePSK(rt.device)
	if err != nil {
		t.Fatal(err)
	}
	key, err := folderhelper.DeriveCheckToken(psk, ts.st.ServerPublicKey(), rt.device)
	psk.Zero()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key[:])
	helper := folderhelper.Config{
		DeviceID: rt.device, CheckToken: key, ServerIP: netip.MustParseAddr("127.0.0.1"), QueryService: query,
	}
	srv := httptest.NewServer(helper.Handler())
	t.Cleanup(srv.Close)
	rt.addr = srv.Listener.Addr().String()
}

func TestAgentServiceStatusTask(t *testing.T) {
	for _, mode := range []string{"normal", "partial", "unknown", "withdraw", "offline"} {
		t.Run(mode, func(t *testing.T) {
			rt := new(taskRuntime)
			var records []audit.AuditEvent
			ts := newTS(t, true, withAudit(&records), func(c *Config) { rt.Runtime = c.Runtime; c.Runtime = rt })
			defer ts.srv.Close()
			ts.st.SetClock(ts.clk.now)
			pc := mustActiveDevice(t, ts.st, "PC")
			rt.device = pc.ID
			other := mustActiveDevice(t, ts.st, "Other")
			tok, secret, err := ts.st.CreateAgentTokenWithPermissions("Task", []string{store.ScopeServiceStatus}, time.Time{}, nil, nil, nil, pc.ID+"/TermService", pc.ID+"/sshd")
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var calls []string
			rt.serve(t, ts, func(name string) (string, error) {
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, name)
				if mode == "withdraw" {
					if _, err := ts.st.RevokeAgentToken(tok.ID); err != nil {
						t.Error(err)
					}
				}
				if mode == "unknown" || (mode == "partial" && name == "sshd") {
					return "", io.ErrUnexpectedEOF
				}
				switch name {
				case "sshd":
					return "stopped", nil
				case "TermService":
					return "running", nil
				default:
					t.Error("queried a service outside the explicit permission")
					return "", io.ErrUnexpectedEOF
				}
			})
			if mode != "offline" {
				defer ts.srv.beginCheckSession(pc.ID)()
			}
			auth := snapshotBearer(secret)
			path := agentTasksPath + pc.ID + "/service-status"
			if mode == "normal" {
				ts.login()
				want(t, ts.req("GET", path, nil), 403, "forbidden")
				want(t, ts.req("GET", path, nil, bearer(secret)), 403, "forbidden")
				want(t, ts.req("GET", agentTasksPath+other.ID+"/service-status", nil, auth), 403, "forbidden")
				want(t, ts.req("GET", path+"?service=other", nil, auth), 400, "invalid_check")
				want(t, ts.req("GET", path, "{}", auth), 400, "invalid_check")
				want(t, ts.req("GET", agentTasksPath+pc.ID+"/run", nil, auth), 403, "forbidden")
				want(t, ts.req("POST", path, nil, auth), 403, "forbidden")
			}
			syncs := ts.syncCount()
			w := ts.req("GET", "/lazywolf"+path, nil, auth)
			mu.Lock()
			defer mu.Unlock()
			if mode == "offline" {
				want(t, w, 502, "check_unavailable")
				if len(calls) != 0 {
					t.Fatal("contacted an offline device")
				}
				return
			}
			if mode == "withdraw" {
				want(t, w, 401, "invalid_token")
				if len(calls) != 1 || strings.Contains(w.Body.String(), "running") {
					t.Fatal("continued after revocation")
				}
				return
			}
			if !slices.Equal(calls, []string{"TermService", "sshd"}) || syncs != ts.syncCount() {
				t.Fatal("unexpected checks or state change")
			}
			if mode == "unknown" {
				want(t, w, 502, "check_unavailable")
				return
			}
			want(t, w, 200, "")
			got := body[struct {
				States map[string]string `json:"states"`
				At     time.Time         `json:"checked_at"`
			}](t, w)
			ssh := "stopped"
			if mode == "partial" {
				ssh = "unknown"
			}
			if len(got.States) != 2 || got.States["TermService"] != "running" || got.States["sshd"] != ssh || got.At.IsZero() || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("incorrect scoped result")
			}
			if last := records[len(records)-1]; last.TokenID != tok.ID || last.DeviceID != pc.ID || last.Action != audit.ActionTokenServiceStatus || last.Outcome != audit.OutcomeSuccess {
				t.Fatal("missing service task audit")
			}
			assertAuditSafe(t, records, secret, tok.ID)
		})
	}
}

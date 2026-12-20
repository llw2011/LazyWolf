package console

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

func captureAuditLog(ts *tsrv) {
	var mu sync.Mutex
	var recs []AuditLogRecord
	prev := ts.srv.cfg.Audit
	ts.srv.cfg.Audit = func(e audit.AuditEvent) {
		if prev != nil {
			prev(e)
		}
		at := e.Time
		if at.IsZero() {
			at = ts.clk.now()
		}
		mu.Lock()
		defer mu.Unlock()
		recs = append(recs, AuditLogRecord{
			Time:            at.UTC(),
			Kind:            "audit",
			Actor:           string(e.Actor),
			Action:          string(e.Action),
			Outcome:         string(e.Outcome),
			DeviceID:        e.DeviceID,
			ServiceID:       e.ServiceID,
			ClaimID:         e.ClaimID,
			TokenID:         e.TokenID,
			PostCommitError: e.PostCommitError,
		})
	}
	ts.srv.cfg.AuditLog = func() (AuditLogSnapshot, error) {
		mu.Lock()
		defer mu.Unlock()
		out := make([]AuditLogRecord, len(recs))
		copy(out, recs)
		return AuditLogSnapshot{Records: out}, nil
	}
}

func getEvents(t *testing.T, ts *tsrv, since, secret string, limit ...int) agentEventsResponse {
	t.Helper()
	q := url.Values{}
	if since != "" {
		q.Set("since", since)
	}
	if len(limit) == 1 {
		q.Set("limit", strconv.Itoa(limit[0]))
	}
	path := "/api/events"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var mods []func(*http.Request)
	if secret != "" {
		mods = append(mods, bearer(secret))
	}
	w := ts.req("GET", path, nil, mods...)
	want(t, w, 200, "")
	raw := w.Body.String()
	if strings.Contains(raw, "target_host") || strings.Contains(raw, "target_port") || strings.Contains(raw, `"endpoint"`) {
		t.Fatalf("events leaked LAN target or endpoint: %s", raw)
	}
	return body[agentEventsResponse](t, w)
}

func TestAgentEventsCursorAndFilters(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	captureAuditLog(ts)

	devA := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "书房电脑"}))
	devB := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "客厅电视"}))
	svA := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "ssh", "port": 22, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22}))
	svB := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "web", "port": 80, "proto": "tcp", "target_host": "10.0.0.2", "target_port": 80}))

	before := eventCursor(ts.clk.now(), false)
	ts.clk.add(time.Second)
	want(t, ts.req("PUT", "/api/grants/"+devA.ID+"/"+svA.ID, nil), 204, "")
	ts.clk.add(time.Second)
	want(t, ts.req("PUT", "/api/grants/"+devB.ID+"/"+svB.ID, nil), 204, "")
	ts.clk.add(time.Second)
	want(t, ts.req("DELETE", "/api/grants/"+devA.ID+"/"+svA.ID, nil), 204, "")

	_, readSecret := createReadToken(t, ts, "只读")
	limited := ts.req("POST", "/api/tokens", map[string]any{
		"name": "限定", "scopes": []string{store.ScopeControl},
		"device_ids": []string{devA.ID}, "service_ids": []string{svA.ID},
	})
	want(t, limited, 200, "")
	limView := body[agentTokenView](t, limited)
	invite, invSecret := createToken(t, ts, "邀请", []string{store.ScopeInvite})

	got := getEvents(t, ts, before, readSecret)
	types := make([]string, 0, len(got.Events))
	for _, ev := range got.Events {
		types = append(types, ev.Type)
		if ev.Type == eventTypeGrantAdd || ev.Type == eventTypeGrantRemove {
			if ev.DeviceID == "" || ev.ServiceID == "" {
				t.Fatalf("grant event missing ids: %+v", ev)
			}
		}
	}
	if strings.Join(types, ",") != eventTypeGrantAdd+","+eventTypeGrantAdd+","+eventTypeGrantRemove {
		t.Fatalf("read events: %v", types)
	}
	if got.HasMore || got.Cursor == "" {
		t.Fatalf("cursor: %+v", got)
	}

	again := getEvents(t, ts, got.Cursor, readSecret)
	if len(again.Events) != 0 {
		t.Fatalf("exclusive cursor still returned events: %+v", again.Events)
	}

	limGot := getEvents(t, ts, before, limView.Token)
	for _, ev := range limGot.Events {
		if ev.DeviceID != devA.ID || ev.ServiceID != svA.ID {
			t.Fatalf("allowlist leaked event: %+v", ev)
		}
	}
	if len(limGot.Events) != 2 { // add + remove for A/A
		t.Fatalf("limited grant events: %d", len(limGot.Events))
	}

	invGot := getEvents(t, ts, before, invSecret)
	for _, ev := range invGot.Events {
		if ev.Type != eventTypeInviteClaimed {
			t.Fatalf("invite token saw non-claim event: %+v", ev)
		}
	}
	if len(invGot.Events) != 0 {
		t.Fatalf("invite token should not see grants: %+v", invGot.Events)
	}

	want(t, ts.req("GET", "/api/events?since=not-a-time", nil, bearer(readSecret)), 400, "invalid")
	want(t, ts.req("GET", "/api/tokens/"+invite.ID+"/audit", nil, bearer(readSecret)), 403, "forbidden")
}

func TestAgentEventsDeviceOnlineAndInviteClaimed(t *testing.T) {
	ts, dev := claimTS(t)
	captureAuditLog(ts)
	want(t, ts.req("POST", "/api/claims/"+ts.openClaim(dev.ID, "qr").ID+"/deliver", nil), 200, "")
	ep := "192.168.210.190:40000"
	hs := ts.clk.now().Add(-time.Minute)
	ts.rt.mu.Lock()
	ts.rt.status.Peers = []PeerStatus{{DeviceID: dev.ID, LastHandshake: &hs, Endpoint: ep}}
	ts.rt.mu.Unlock()
	ts.srv.streamOpened(dev.ID)
	_, secret := createReadToken(t, ts, "只读")

	got := getEvents(t, ts, "", secret)
	if strings.Contains(ts.req("GET", "/api/events", nil, bearer(secret)).Body.String(), ep) {
		t.Fatal("device_online event leaked endpoint")
	}
	var online, claimed int
	for _, ev := range got.Events {
		switch ev.Type {
		case eventTypeDeviceOnline:
			online++
			if ev.DeviceID != dev.ID || ev.LastHandshake == nil || ev.Online == nil || !*ev.Online {
				t.Fatalf("device_online: %+v", ev)
			}
		case eventTypeInviteClaimed:
			claimed++
			if ev.DeviceID != dev.ID || ev.ClaimID == "" {
				t.Fatalf("invite_claimed: %+v", ev)
			}
		}
	}
	if online != 1 {
		t.Fatalf("expected one device_online, got %+v", got.Events)
	}
	// First poll without since is a presence snapshot only for audit-less
	// history? invite was delivered before the poll; omitted since still
	// includes historical successful claim_deliver plus the snapshot.
	if claimed != 1 {
		t.Fatalf("expected invite_claimed on first poll, got %+v", got.Events)
	}

	// since at handshake time is exclusive, so the same handshake drops out.
	afterHS := getEvents(t, ts, hs.UTC().Format(time.RFC3339Nano), secret)
	for _, ev := range afterHS.Events {
		if ev.Type == eventTypeDeviceOnline {
			t.Fatalf("handshake at cursor was not exclusive: %+v", ev)
		}
	}

	beforeHS := getEvents(t, ts, hs.UTC().Add(-time.Second).Format(time.RFC3339Nano), secret)
	found := false
	for _, ev := range beforeHS.Events {
		if ev.Type == eventTypeDeviceOnline && ev.DeviceID == dev.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing device_online after earlier cursor: %+v", beforeHS.Events)
	}

	ts.srv.cfg.Runtime = &stoppedTestRuntime{}
	stopped := getEvents(t, ts, "", secret)
	for _, ev := range stopped.Events {
		if ev.Type == eventTypeDeviceOnline {
			t.Fatalf("stopped engine emitted device_online: %+v", ev)
		}
	}
}

func TestTokenAuditRecordsByTokenID(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	captureAuditLog(ts)
	view, secret := createReadToken(t, ts, "只读")
	want(t, ts.req("GET", "/api/devices", nil, bearer(secret)), 200, "")
	other, _ := createReadToken(t, ts, "另一个")

	w := ts.req("GET", "/api/tokens/"+view.ID+"/audit", nil)
	want(t, w, 200, "")
	res := body[tokenAuditResponse](t, w)
	if !res.Available || len(res.Records) == 0 {
		t.Fatalf("expected this token's audit rows: %+v", res)
	}
	for _, rec := range res.Records {
		if rec.TokenID != view.ID {
			t.Fatalf("row for another token: %+v", rec)
		}
	}
	otherW := ts.req("GET", "/api/tokens/"+other.ID+"/audit", nil)
	want(t, otherW, 200, "")
	otherRes := body[tokenAuditResponse](t, otherW)
	for _, rec := range otherRes.Records {
		if rec.TokenID != other.ID {
			t.Fatalf("other token list mixed rows: %+v", rec)
		}
		if rec.TokenID == view.ID {
			t.Fatalf("leaked first token into second list")
		}
	}
	want(t, ts.req("GET", "/api/tokens/atk_ffffffffffffffff/audit", nil), 404, "not_found")
}

func TestAgentEventsJSONShape(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	_, secret := createReadToken(t, ts, "只读")
	w := ts.req("GET", "/api/events", nil, bearer(secret))
	want(t, w, 200, "")
	var raw map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["events"]; !ok {
		t.Fatalf("missing events: %s", w.Body)
	}
	if _, ok := raw["cursor"].(string); !ok {
		t.Fatalf("missing cursor: %s", w.Body)
	}
	if _, ok := raw["has_more"].(bool); !ok {
		t.Fatalf("missing has_more: %s", w.Body)
	}
}

func TestAgentEventsSnapshotOnlyOnLastReplayPage(t *testing.T) {
	ts, dev := claimTS(t)
	captureAuditLog(ts)
	want(t, ts.req("POST", "/api/claims/"+ts.openClaim(dev.ID, "qr").ID+"/deliver", nil), 200, "")
	sv := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "ssh", "port": 22, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22}))
	for i := 0; i < 5; i++ {
		ts.clk.add(time.Second)
		want(t, ts.req("PUT", "/api/grants/"+dev.ID+"/"+sv.ID, nil), 204, "")
		ts.clk.add(time.Second)
		want(t, ts.req("DELETE", "/api/grants/"+dev.ID+"/"+sv.ID, nil), 204, "")
	}
	hs := ts.clk.now().Add(-time.Minute)
	ts.rt.mu.Lock()
	ts.rt.status.Peers = []PeerStatus{{DeviceID: dev.ID, LastHandshake: &hs, Endpoint: "192.168.210.190:40000"}}
	ts.rt.mu.Unlock()
	ts.srv.streamOpened(dev.ID)
	_, secret := createReadToken(t, ts, "只读")

	var pages []agentEventsResponse
	since := ""
	for i := 0; i < 20; i++ {
		page := getEvents(t, ts, since, secret, 3)
		pages = append(pages, page)
		if !page.HasMore {
			break
		}
		if page.Cursor == "" {
			t.Fatal("has_more without cursor")
		}
		since = page.Cursor
	}
	if len(pages) < 2 {
		t.Fatalf("expected more than one page, got %d", len(pages))
	}
	if pages[len(pages)-1].HasMore {
		t.Fatal("did not reach last page")
	}
	for i, page := range pages {
		var online int
		for _, ev := range page.Events {
			if ev.Type == eventTypeDeviceOnline {
				online++
				if ev.DeviceID != dev.ID {
					t.Fatalf("page %d unexpected device_online: %+v", i, ev)
				}
			}
		}
		if i < len(pages)-1 {
			if online != 0 {
				t.Fatalf("page %d is not last but includes online snapshot: %+v", i, page.Events)
			}
			continue
		}
		if online != 1 {
			t.Fatalf("last page missing online snapshot: %+v", page.Events)
		}
	}
}

package console

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/authguard"
	"lazywolf/internal/store"
)

// Requests run against the handler directly. The addresses below are
// synthetic transport peers, never network destinations.
func TestAgentGuardAnonymousFailures(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, withAudit(&events))
	ts.login()
	_, secret := createReadToken(t, ts, "reader")
	events = nil
	const peer = "192.0.2.8"
	unknown := store.AgentTokenPrefix + strings.Repeat("A", 43)
	if !store.ValidAgentTokenFormat(unknown) {
		t.Fatal("invalid test fixture")
	}

	for i := range 12 {
		// Both API mounts and methods must share a budget even if the
		// client's apparent TCP port and claimed forwarding headers vary.
		method, path := "GET", "/api/devices"
		if i%2 == 1 {
			method, path = "POST", "/lazywolf/api/devices"
		}
		w := ts.req(method, path, "invalid", bearer(unknown), header("Content-Type", "text/plain"), func(r *http.Request) {
			r.RemoteAddr = peer + ":" + strconv.Itoa(50000+i)
			r.Header.Set("X-Forwarded-For", "192.0.2."+strconv.Itoa(100+i))
			r.Header.Set("Forwarded", "for=127.0.0.1")
		})
		want(t, w, 401, "invalid_token")
	}
	w := ts.req("POST", "/api/devices", nil, from(peer), bearer(secret))
	want(t, w, 429, "throttled")
	if w.Header().Get("Retry-After") != "15" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing retry or cache protection")
	}
	stats := ts.srv.agentGuard.Snapshot()
	if stats.Failed != 12 || stats.Throttled != 1 || stats.Pending != 0 || len(events) != 2 ||
		events[0].Action != audit.ActionAccessDenied || events[1].Action != audit.ActionRateLimit {
		t.Fatalf("unexpected anonymous accounting: %+v, audit entries %d", stats, len(events))
	}
	for _, e := range events {
		if e.TokenID != "" || e.Action == audit.ActionDeviceCreate {
			t.Fatal("unverified request attributed to a credential or operation")
		}
	}
	if strings.Contains(ts.logs.String(), unknown) || strings.Contains(ts.logs.String(), secret) {
		t.Fatal("credential logged")
	}
	want(t, ts.req("GET", "/api/devices", nil, from(peer)), 200, "")
	want(t, ts.req("GET", "/api/devices", nil, from("192.0.2.9"), bearer(secret)), 200, "")
	ts.clk.add(16 * time.Second)
	want(t, ts.req("GET", "/api/devices", nil, from(peer), bearer(secret)), 200, "")
}

func TestAgentGuardSummaryWithoutDisk(t *testing.T) {
	for _, broken := range []bool{false, true} {
		ts := newTS(t, true, func(c *Config) {
			if broken {
				c.AuditLog = func() (AuditLogSnapshot, error) {
					return AuditLogSnapshot{}, errAuditLogUnavailable
				}
			}
		})
		ts.login()
		want(t, ts.req("GET", "/api/devices", nil, bearer("bad")), 401, "invalid_token")
		w := ts.req("GET", "/api/audit/records", nil)
		if broken {
			want(t, w, 503, "unavailable")
		} else {
			want(t, w, 200, "")
		}
		if !strings.Contains(w.Body.String(), `"agent_failed":1`) {
			t.Fatal("lost in-memory summary during audit outage")
		}
	}
}

func TestAgentGuardAuditCoalescingAndPrivacy(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, withAudit(&events), func(c *Config) {
		c.AuditLog = func() (AuditLogSnapshot, error) { return AuditLogSnapshot{}, nil }
		c.RelayAuth = func() authguard.Stats { return authguard.Stats{Failed: 4, Busy: 1, Throttled: 2} }
	})
	ts.login()
	_, secret := createToken(t, ts, "auditor", []string{store.ScopeAudit})
	events = nil
	for i := range 20 {
		want(t, ts.req("GET", "/api/devices", nil, from("192.0.2."+strconv.Itoa(i+1)), bearer("invalid")), 401, "invalid_token")
	}
	if len(events) != 1 || events[0].Actor != audit.ActorAgent || events[0].TokenID != "" || events[0].DeviceID != "" {
		t.Fatal("expected one anonymous authentication failure")
	}
	ts.clk.add(time.Minute)
	want(t, ts.req("GET", "/api/devices", nil, bearer("invalid")), 401, "invalid_token")
	if len(events) != 2 || events[0].Time.Equal(events[1].Time) {
		t.Fatal("new activity after the coalescing period must be recorded")
	}
	const path = "/api/audit/records"
	w := ts.req("GET", path, nil)
	want(t, w, 200, "")
	summary := body[auditRecordsResponse](t, w).Protection
	if summary == nil || *summary != (protectionSummary{AgentFailed: 21, RelayFailed: 4, RelayLimited: 3}) {
		t.Fatalf("bad protection totals: %+v", summary)
	}
	for _, w := range []string{
		ts.req("GET", path, nil, bearer(secret)).Body.String(),
		ts.req("GET", path+"?limit=5", nil).Body.String(),
	} {
		if strings.Contains(w, "protection") || !strings.Contains(w, "recent") {
			t.Fatal("only the unfiltered admin report should include authentication totals")
		}
	}
}

func TestAgentGuardKnownCredentialAudit(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, withAudit(&events))
	ts.login()
	tok, secret := createReadToken(t, ts, "reader")
	events = nil
	peer := from("192.0.2.8")
	for range 14 {
		want(t, ts.req("POST", "/api/devices", nil, peer, bearer(secret)), 403, "forbidden")
	}
	if stats := ts.srv.agentGuard.Snapshot(); stats.Failed != 0 || stats.Pending != 0 || len(events) != 14 ||
		!hasAudit(events, audit.ActionAccessDenied, tok.ID, audit.OutcomeDenied) {
		t.Fatal("permission denials must preserve audit without counting as failed authentication")
	}
	want(t, ts.req("POST", "/api/tokens/"+tok.ID+"/revoke", nil), 200, "")
	events = nil
	want(t, ts.req("POST", "/api/devices", nil, peer, bearer(secret)), 401, "invalid_token")
	if stats := ts.srv.agentGuard.Snapshot(); stats.Failed != 1 || stats.Pending != 0 || len(events) != 1 ||
		!hasAudit(events, audit.ActionAccessDenied, tok.ID, audit.OutcomeDenied) {
		t.Fatal("revoked token must count once and retain its audit entry")
	}
	assertAuditSafe(t, events, secret, tok.ID)
}

func TestAgentGuardMalformedBearerNeverFallsBack(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	_, secret := createReadToken(t, ts, "reader")
	malformed := [][]string{
		{"Bearer"}, {"bEaReR\t" + secret}, {"Bearer bad value"},
		{"Basic ignored", "Bearer " + secret}, {"Bearer " + secret, "Bearer " + secret},
		{"Basic ignored, Bearer " + secret},
	}
	for _, values := range malformed {
		want(t, ts.req("GET", "/api/devices", nil, func(r *http.Request) {
			for _, v := range values {
				r.Header.Add("Authorization", v)
			}
		}), 401, "invalid_token")
	}
	want(t, ts.req("GET", "/api/devices", nil, header("Authorization", "Basic ignored")), 200, "")
	if stats := ts.srv.agentGuard.Snapshot(); stats.Failed != uint64(len(malformed)) || stats.Pending != 0 {
		t.Fatalf("malformed bearer accounting: %+v", stats)
	}
}

func TestAgentGuardSlotLifetime(t *testing.T) {
	var ts *tsrv
	handlerCalled := false
	ts = newTS(t, true, func(c *Config) {
		c.AuditLog = func() (AuditLogSnapshot, error) {
			handlerCalled = true
			if ts.srv.agentGuard.Snapshot().Pending != 0 {
				t.Error("handler held authentication slot")
			}
			return AuditLogSnapshot{}, nil
		}
	})
	ts.login()
	_, secret := createToken(t, ts, "auditor", []string{store.ScopeAudit})
	const peer = "192.0.2.8"
	var slots []*authguard.Ticket
	for range 4 {
		slot, _ := ts.srv.agentGuard.Begin(peer+":55000", false)
		if slot == nil {
			t.Fatal("guard unexpectedly busy")
		}
		slots = append(slots, slot)
	}
	w := ts.req("GET", "/api/audit/records", nil, from(peer), bearer(secret))
	want(t, w, 429, "throttled")
	if handlerCalled || w.Header().Get("Retry-After") == "" || ts.srv.agentGuard.Snapshot().Busy != 1 {
		t.Fatal("busy response must be retryable without calling handler")
	}
	for _, slot := range slots {
		slot.Finish(authguard.Abandon)
	}
	want(t, ts.req("POST", "/api/devices", "x", from(peer), bearer(secret), header("Content-Type", "text/plain")), 415, "content_type")
	want(t, ts.req("GET", "/api/audit/records", nil, from(peer), bearer(secret)), 200, "")
	if stats := ts.srv.agentGuard.Snapshot(); !handlerCalled || stats.Failed != 0 || stats.Pending != 0 {
		t.Fatalf("authentication slot lifecycle: %+v", stats)
	}
}

func TestAgentGuardLoopbackProxy(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	_, secret := createReadToken(t, ts, "reader")
	const path = "/lazywolf/api/devices"
	for i := range 12 {
		claim := "192.0.2." + strconv.Itoa(i+1)
		want(t, ts.req("GET", path, nil, bearer("bad"),
			header("X-Forwarded-For", claim), header("Forwarded", "for="+claim)), 401, "invalid_token")
	}
	w := ts.req("GET", path, nil, bearer(secret), header("X-Forwarded-For", "192.0.2.45"))
	want(t, w, 429, "throttled")
	if w.Header().Get("Retry-After") != "1" {
		t.Fatal("a shared proxy should allow an early retry")
	}
	ts.clk.add(time.Second)
	want(t, ts.req("GET", path, nil, bearer(secret)), 200, "")
}

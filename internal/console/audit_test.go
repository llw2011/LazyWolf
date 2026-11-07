package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
)

func TestAuditControlPlane(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
	check := func(action audit.Action, outcome audit.Outcome, dev, svc, claim string) {
		t.Helper()
		if len(events) == 0 {
			t.Fatalf("missing %s event", action)
		}
		e := events[len(events)-1]
		if e.Action != action || e.Outcome != outcome || e.DeviceID != dev || e.ServiceID != svc || e.ClaimID != claim || !e.Time.Equal(ts.clk.now()) || e.Time.Location() != time.UTC {
			t.Fatalf("unexpected event: %+v", e)
		}
	}
	want(t, ts.req("POST", "/api/login", map[string]string{"password": "bad-secret"}), 401, "bad_password")
	check(audit.ActionLogin, audit.OutcomeDenied, "", "", "")
	ts.login()
	check(audit.ActionLogin, audit.OutcomeSuccess, "", "", "")
	d := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "secret-device-name"}))
	check(audit.ActionDeviceCreate, audit.OutcomeSuccess, d.ID, "", "")
	want(t, ts.req("PATCH", "/api/devices/"+d.ID, map[string]string{"name": "renamed"}), 200, "")
	check(audit.ActionDeviceRename, audit.OutcomeSuccess, d.ID, "", "")
	svReq := map[string]any{"name": "sensitive-service-name", "port": 22, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22}
	w := ts.req("POST", "/api/services", svReq)
	want(t, w, 201, "")
	sv := body[serviceView](t, w)
	check(audit.ActionServiceCreate, audit.OutcomeSuccess, "", sv.ID, "")
	want(t, ts.req("PUT", "/api/services/"+sv.ID, svReq), 200, "")
	check(audit.ActionServiceUpdate, audit.OutcomeSuccess, "", sv.ID, "")
	want(t, ts.req("PUT", "/api/grants/"+d.ID+"/"+sv.ID, nil), 204, "")
	check(audit.ActionGrantAdd, audit.OutcomeSuccess, d.ID, sv.ID, "")
	want(t, ts.req("DELETE", "/api/grants/"+d.ID+"/"+sv.ID, nil), 204, "")
	check(audit.ActionGrantRemove, audit.OutcomeSuccess, d.ID, sv.ID, "")
	want(t, ts.req("PUT", "/api/settings", ts.st.Settings()), 200, "")
	check(audit.ActionSettingsUpdate, audit.OutcomeSuccess, "", "", "")
	want(t, ts.req("DELETE", "/api/services/"+sv.ID, nil), 204, "")
	check(audit.ActionServiceDelete, audit.OutcomeSuccess, "", sv.ID, "")
	want(t, ts.req("POST", "/api/devices/"+d.ID+"/revoke", nil), 200, "")
	check(audit.ActionDeviceRevoke, audit.OutcomeSuccess, d.ID, "", "")
	want(t, ts.req("DELETE", "/api/devices/"+d.ID, nil), 204, "")
	check(audit.ActionDeviceDelete, audit.OutcomeSuccess, d.ID, "", "")
	want(t, ts.req("PATCH", "/api/devices/dev_secret-device-name", map[string]string{"name": "secret-device-name"}), 404, "not_found")
	check(audit.ActionDeviceRename, audit.OutcomeDenied, "", "", "")
	want(t, ts.req("POST", "/api/devices", map[string]string{"name": "secret-device-name"}, noHeader(CSRFHeader)), 403, "csrf")
	check(audit.ActionDeviceCreate, audit.OutcomeDenied, "", "", "")
	data, _ := json.Marshal(events)
	for _, secret := range []string{"bad-secret", testPW, "secret-device-name", "sensitive-service-name", "/api/"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("sensitive input found in audit event")
		}
	}
}

func TestAuditClaimAndRevocation(t *testing.T) {
	var events []audit.AuditEvent
	ts, d := claimTS(t, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
	link := ts.openClaim(d.ID, "link")
	e := events[len(events)-1]
	if e.Action != audit.ActionClaimCreate || e.Outcome != audit.OutcomeSuccess || e.DeviceID != d.ID || e.ClaimID != link.ID {
		t.Fatalf("creation: %+v", e)
	}
	n := len(events)
	want(t, ts.claimReq("GET", link.Path, ""), 200, "")
	if len(events) != n {
		t.Fatal("claim page view must not be recorded as delivery")
	}
	want(t, ts.claimReq("POST", link.Path, "confirm=1"), 200, "")
	if len(events) != n+1 {
		t.Fatal("missing claim event")
	}
	e = events[len(events)-1]
	if e.Actor != audit.ActorClaim || e.Action != audit.ActionClaimDeliver || e.Outcome != audit.OutcomeSuccess || e.DeviceID != d.ID || e.ClaimID != link.ID {
		t.Fatalf("delivery: %+v", e)
	}
	want(t, ts.claimReq("POST", link.Path, "confirm=1"), 404, "")
	e = events[len(events)-1]
	if e.Outcome != audit.OutcomeDenied || e.ClaimID != "" || e.DeviceID != "" {
		t.Fatalf("repeat: %+v", e)
	}
	data, _ := json.Marshal(events)
	if strings.Contains(string(data), strings.TrimPrefix(link.Path, claimPrefix)) || strings.Contains(string(data), link.Path) {
		t.Fatal("claim credential leaked to audit")
	}
	d2 := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "qr-device"}))
	qr := ts.openClaim(d2.ID, "qr")
	want(t, ts.req("DELETE", "/api/claims/"+qr.ID, nil), 200, "")
	e = events[len(events)-1]
	if e.Action != audit.ActionClaimRevoke || e.Outcome != audit.OutcomeSuccess || e.DeviceID != d2.ID || e.ClaimID != qr.ID {
		t.Fatalf("claim revocation: %+v", e)
	}
	qr = ts.openClaim(d2.ID, "qr")
	want(t, ts.req("POST", "/api/claims/"+qr.ID+"/deliver", nil), 200, "")
	e = events[len(events)-1]
	if e.Actor != audit.ActorConsole || e.Action != audit.ActionClaimDeliver || e.Outcome != audit.OutcomeSuccess || e.DeviceID != d2.ID || e.ClaimID != qr.ID {
		t.Fatalf("qr delivery: %+v", e)
	}
	d3 := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "client-device"}))
	clientClaim := ts.openClaim(d3.ID, "link")
	priv, pub := newPub(t)
	defer priv.Zero()
	want(t, ts.clientKeyReq(clientClaim.Path, keyForm(pub.String())), 200, "")
	e = events[len(events)-1]
	if e.Actor != audit.ActorClaim || e.Action != audit.ActionClaimDeliver || e.Outcome != audit.OutcomeSuccess || e.DeviceID != d3.ID || e.ClaimID != clientClaim.ID {
		t.Fatalf("client key delivery: %+v", e)
	}
	data, _ = json.Marshal(events)
	for _, secret := range []string{strings.TrimPrefix(clientClaim.Path, claimPrefix), pub.String(), string(priv.AppendBase64(nil))} {
		if strings.Contains(string(data), secret) {
			t.Fatal("claim token or key leaked to audit")
		}
	}
}

func TestAuditSinkPanicAndCommitOutcome(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	d := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "device"}))
	ts.srv.cfg.Audit = func(audit.AuditEvent) { panic("sink failed") }
	want(t, ts.req("POST", "/api/devices/"+d.ID+"/revoke", nil), 200, "")
	if got, err := ts.st.Device(d.ID); err != nil || got.Status != "revoked" {
		t.Fatal("audit failure blocked revocation")
	}
	var event audit.AuditEvent
	ts.srv.cfg.Audit = func(e audit.AuditEvent) { event = e }
	r := httptest.NewRequest(http.MethodPost, "/api/devices/"+d.ID+"/revoke", nil)
	w, r, finish := ts.srv.beginAudit(httptest.NewRecorder(), r)
	auditCommitted(r, d.ID, "", "")
	w.WriteHeader(500)
	finish()
	if event.Outcome != audit.OutcomeSuccess {
		t.Fatalf("committed change misreported: %+v", event)
	}
}

func TestAuditLoginLock(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
	for i := 0; i < 5; i++ {
		want(t, ts.req("POST", "/api/login", map[string]string{"password": "wrong"}), 401, "bad_password")
	}
	if e := events[len(events)-1]; e.Action != audit.ActionRateLimit || e.Outcome != audit.OutcomeDenied {
		t.Fatalf("lock: %+v", e)
	}
	want(t, ts.req("POST", "/api/login", map[string]string{"password": "wrong"}), 429, "locked")
	if e := events[len(events)-1]; e.Action != audit.ActionRateLimit || e.Outcome != audit.OutcomeDenied {
		t.Fatalf("locked refusal: %+v", e)
	}
}

func TestAuditPublicClaimRefusalsAndLimit(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, func(c *Config) {
		c.Audit = func(e audit.AuditEvent) { events = append(events, e) }
		c.Claim = ClaimLimits{Requests: 2, Window: time.Minute, Failures: 10, Lockout: time.Minute}
	})
	const path = "/claim/private-token-test"
	for _, method := range []string{"GET", "HEAD"} {
		want(t, ts.claimReq(method, path, ""), 404, "")
		e := events[len(events)-1]
		if e.Actor != audit.ActorClaim || e.Action != audit.ActionAccessDenied || e.Outcome != audit.OutcomeDenied || e.ClaimID != "" {
			t.Fatalf("refusal: %+v", e)
		}
	}
	want(t, ts.claimReq("POST", path, "confirm=1"), 429, "")
	if e := events[len(events)-1]; e.Action != audit.ActionRateLimit || e.Outcome != audit.OutcomeDenied {
		t.Fatalf("rate limit: %+v", e)
	}
	data, _ := json.Marshal(events)
	if strings.Contains(string(data), "private-token-test") || strings.Contains(string(data), "/claim/") {
		t.Fatal("claim credential leaked to audit")
	}
}

func TestAuditHealthStatus(t *testing.T) {
	health := AuditHealth{}
	ts := newTS(t, true, func(c *Config) {
		c.Audit = func(audit.AuditEvent) {}
		c.AuditHealth = func() AuditHealth { return health }
	})
	want(t, ts.req("GET", "/api/status", nil), 401, "unauthenticated")
	ts.login()
	get := func() AuditHealth {
		t.Helper()
		w := ts.req("GET", "/api/status", nil)
		want(t, w, 200, "")
		return body[struct {
			Audit AuditHealth `json:"audit"`
		}](t, w).Audit
	}
	if got := get(); got.Degraded || got.Dropped != 0 {
		t.Fatalf("healthy: %+v", got)
	}
	health.Dropped = 3
	if got := get(); !got.Degraded || got.Dropped != 3 {
		t.Fatalf("dropped: %+v", got)
	}
	health.Dropped = 0
	// A malformed user-provided identifier must not count as a legacy ID.
	want(t, ts.req("PATCH", "/api/devices/dev_invalid", map[string]string{"name": "test"}), 404, "not_found")
	if got := get(); got.Degraded || got.RedactedIDs != 0 {
		t.Fatalf("untrusted input affected health: %+v", got)
	}
	// A noncanonical ID from a successful store operation is omitted and counted.
	r := httptest.NewRequest(http.MethodPatch, "/api/devices/legacy", nil)
	w, r, finish := ts.srv.beginAudit(httptest.NewRecorder(), r)
	auditCommitted(r, "legacy", "", "")
	w.WriteHeader(200)
	finish()
	if got := get(); !got.Degraded || got.RedactedIDs != 1 {
		t.Fatalf("redaction: %+v", got)
	}
	ts.srv.cfg.AuditHealth = func() AuditHealth { panic("must not leak") }
	if got := get(); !got.Degraded {
		t.Fatalf("callback panic: %+v", got)
	}
}

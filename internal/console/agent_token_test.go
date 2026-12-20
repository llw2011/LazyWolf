package console

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

func createToken(t *testing.T, ts *tsrv, name string, scopes []string, mods ...func(*http.Request)) (view agentTokenView, secret string) {
	t.Helper()
	ts.st.SetClock(ts.clk.now)
	payload := map[string]any{"name": name, "ttl_days": 90}
	if scopes != nil {
		payload["scopes"] = scopes
	}
	w := ts.req("POST", "/api/tokens", payload, mods...)
	want(t, w, 200, "")
	v := body[agentTokenView](t, w)
	raw, _ := json.Marshal(v)
	if v.Token == "" || v.ID == "" || v.Prefix == "" || strings.Contains(string(raw), "token_hash") {
		t.Fatalf("create view: %+v", v)
	}
	if !store.ValidAgentTokenFormat(v.Token) || v.Status != "active" {
		t.Fatalf("issued token: %+v", v)
	}
	return v, v.Token
}

func createReadToken(t *testing.T, ts *tsrv, name string, mods ...func(*http.Request)) (view agentTokenView, secret string) {
	t.Helper()
	return createToken(t, ts, name, nil, mods...)
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Del("Cookie")
		r.Header.Set("Authorization", "Bearer "+token)
	}
}

func withAudit(evs *[]audit.AuditEvent) func(*Config) {
	return func(c *Config) {
		c.Audit = func(e audit.AuditEvent) {
			*evs = append(*evs, e)
		}
	}
}

func TestAgentTokenShowOnceAndHashOnly(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	created, secret := createReadToken(t, ts, "家庭助手")
	if created.Name != "家庭助手" || created.Prefix == secret {
		t.Fatalf("create: %+v", created)
	}

	w := ts.req("GET", "/api/tokens", nil)
	want(t, w, 200, "")
	list := body[[]agentTokenView](t, w)
	if len(list) != 1 || list[0].Token != "" || list[0].ID != created.ID || list[0].Name != "家庭助手" {
		t.Fatalf("list: %+v", list)
	}
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "token_hash") {
		t.Fatal("list leaked the secret or hash")
	}

	data, err := os.ReadFile(filepath.Join(ts.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatal("plaintext token persisted")
	}
	logs := ts.logs.String()
	if strings.Contains(logs, secret) {
		t.Fatal("plaintext token appeared in console logs")
	}
}

func TestAgentTokenBearerReadAndRejects(t *testing.T) {
	var evs []audit.AuditEvent
	ts := newTS(t, true, withAudit(&evs), func(c *Config) {
		c.AuditLog = func() (AuditLogSnapshot, error) {
			return AuditLogSnapshot{Records: []AuditLogRecord{{
				Time: time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC), Kind: "audit",
				Action: "login", Outcome: "success",
			}}}, nil
		}
	})
	ts.login()
	created, secret := createReadToken(t, ts, "只读")
	cookie := ts.cookie

	w := ts.req("GET", "/api/devices", nil, bearer(secret))
	want(t, w, 200, "")
	if strings.Contains(w.Body.String(), secret) {
		t.Fatal("device list leaked the token")
	}

	w = ts.req("GET", "/api/audit/records", nil, bearer(secret))
	want(t, w, 403, "forbidden")
	auditor, auditSecret := createToken(t, ts, "日志", []string{store.ScopeAudit})
	w = ts.req("GET", "/api/audit/records", nil, bearer(auditSecret))
	want(t, w, 200, "")
	want(t, ts.req("GET", "/api/devices", nil, bearer(auditSecret)), 403, "forbidden")
	w = ts.req("GET", "/api/services", nil, bearer(secret))
	want(t, w, 200, "")
	w = ts.req("GET", "/api/grants", nil, bearer(secret))
	want(t, w, 200, "")
	w = ts.req("GET", "/api/audit/export", nil, bearer(secret))
	want(t, w, 403, "forbidden")

	// Cookie value and admin password are not agent credentials.
	w = ts.req("GET", "/api/devices", nil, bearer(cookie))
	want(t, w, 401, "invalid_token")
	w = ts.req("GET", "/api/devices", nil, bearer(testPW))
	want(t, w, 401, "invalid_token")
	w = ts.req("GET", "/api/devices", nil, bearer(""))
	want(t, w, 401, "invalid_token")
	w = ts.req("GET", "/api/devices", nil, bearer("lw_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	want(t, w, 401, "invalid_token")

	// Privileged and unlistable routes are not callable with a read token.
	forbidden := []struct{ method, path string }{
		{"POST", "/api/devices"},
		{"POST", "/api/audit/ack"},
		{"PUT", "/api/settings"},
		{"POST", "/api/setup"},
		{"GET", "/api/session"},
		{"GET", "/api/settings"},
		{"GET", "/api/tokens"},
		{"POST", "/api/tokens"},
		{"GET", "/api/status"},
		{"GET", "/api/claims"},
		{"GET", "/api/audit/export"},
	}
	for _, c := range forbidden {
		reqBody := any(nil)
		if c.method != "GET" {
			reqBody = map[string]any{"name": "x", "password": testPW, "endpoint": "example.com:51888"}
		}
		w = ts.req(c.method, c.path, reqBody, bearer(secret))
		if w.Code != 403 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
		want(t, w, 403, "forbidden")
	}

	// Need a device to exercise invite/revoke paths.
	dev := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "书房电脑"}))
	w = ts.req("POST", "/api/devices/"+dev.ID+"/revoke", map[string]string{}, bearer(secret))
	want(t, w, 403, "forbidden")
	_ = ts.req("PUT", "/api/settings", map[string]any{"endpoint": "example.com:51888", "claim_ttl_minutes": 15})
	w = ts.req("POST", "/api/devices/"+dev.ID+"/claims", map[string]string{"kind": "link"}, bearer(secret))
	want(t, w, 403, "forbidden")
	devs := body[[]deviceView](t, ts.req("GET", "/api/devices", nil))
	if len(devs) != 1 || devs[0].Status != store.StatusPending {
		t.Fatalf("device mutated by forbidden calls: %+v", devs)
	}

	if strings.Contains(ts.logs.String(), secret) {
		t.Fatal("plaintext token appeared in console logs")
	}
	assertAuditSafe(t, evs, secret, created.ID)
	if !hasAudit(evs, audit.ActionTokenReadDevices, created.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing device-list audit: %+v", evs)
	}
	if !hasAudit(evs, audit.ActionTokenReadAudit, auditor.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing audit-read audit: %+v", evs)
	}
	if !hasAudit(evs, audit.ActionTokenReadServices, created.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing services-read audit: %+v", evs)
	}
	if !hasAudit(evs, audit.ActionTokenReadGrants, created.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing grants-read audit: %+v", evs)
	}
	if !hasAudit(evs, audit.ActionAccessDenied, created.ID, audit.OutcomeDenied) {
		t.Fatalf("missing denied audit: %+v", evs)
	}
}

func TestAgentTokenRevokeAndExpiryRejected(t *testing.T) {
	var evs []audit.AuditEvent
	ts := newTS(t, true, withAudit(&evs))
	ts.st.SetClock(ts.clk.now)
	ts.login()
	created, secret := createReadToken(t, ts, "可撤销")

	w := ts.req("POST", "/api/tokens/"+created.ID+"/revoke", map[string]string{})
	want(t, w, 200, "")
	rev := body[agentTokenView](t, w)
	if rev.Token != "" || rev.Status != "revoked" || rev.RevokedAt == nil {
		t.Fatalf("revoke view: %+v", rev)
	}
	w = ts.req("GET", "/api/devices", nil, bearer(secret))
	want(t, w, 401, "invalid_token")

	created2, secret2 := createReadToken(t, ts, "将过期")
	ts.clk.add(91 * 24 * time.Hour)
	w = ts.req("GET", "/api/devices", nil, bearer(secret2))
	want(t, w, 401, "invalid_token")

	if strings.Contains(ts.logs.String(), secret) || strings.Contains(ts.logs.String(), secret2) {
		t.Fatal("plaintext token appeared in console logs")
	}
	assertAuditSafe(t, evs, secret, created.ID)
	assertAuditSafe(t, evs, secret2, created2.ID)
	if !hasAudit(evs, audit.ActionAccessDenied, created.ID, audit.OutcomeDenied) {
		t.Fatalf("revoked use not audited: %+v", evs)
	}
	if !hasAudit(evs, audit.ActionAccessDenied, created2.ID, audit.OutcomeDenied) {
		t.Fatalf("expired use not audited: %+v", evs)
	}
}

func TestAgentTokenAdminRequiresSession(t *testing.T) {
	ts := newTS(t, true)
	w := ts.req("GET", "/api/tokens", nil)
	want(t, w, 401, "unauthenticated")
	w = ts.req("POST", "/api/tokens", map[string]any{"name": "x", "ttl_days": 7})
	want(t, w, 401, "unauthenticated")
	ts.login()
	w = ts.req("POST", "/api/tokens", map[string]any{"name": "x", "ttl_days": 7}, func(r *http.Request) {
		r.Header.Del(CSRFHeader)
	})
	want(t, w, 403, "csrf")
}

func TestAgentTokenDefaultTTL(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	ts.st.SetClock(ts.clk.now)

	w := ts.req("POST", "/api/tokens", map[string]any{"name": "只读"})
	want(t, w, 200, "")
	read := body[agentTokenView](t, w)
	if read.ExpiresAt.Sub(read.CreatedAt) != store.DefaultAgentTokenTTL {
		t.Fatalf("read-only default: created=%s expires=%s", read.CreatedAt, read.ExpiresAt)
	}

	w = ts.req("POST", "/api/tokens", map[string]any{"name": "邀请", "scopes": []string{store.ScopeInvite}})
	want(t, w, 200, "")
	inv := body[agentTokenView](t, w)
	if inv.ExpiresAt.Sub(inv.CreatedAt) != store.DefaultInviteAgentTokenTTL {
		t.Fatalf("invite default: created=%s expires=%s", inv.CreatedAt, inv.ExpiresAt)
	}

	w = ts.req("POST", "/api/tokens", map[string]any{"name": "两者", "scopes": []string{store.ScopeRead, store.ScopeInvite}})
	want(t, w, 200, "")
	both := body[agentTokenView](t, w)
	if both.ExpiresAt.Sub(both.CreatedAt) != store.DefaultInviteAgentTokenTTL {
		t.Fatalf("read+invite default: created=%s expires=%s", both.CreatedAt, both.ExpiresAt)
	}

	w = ts.req("POST", "/api/tokens", map[string]any{"name": "长期邀请", "scopes": []string{store.ScopeInvite}, "ttl_days": 90})
	want(t, w, 200, "")
	long := body[agentTokenView](t, w)
	if long.ExpiresAt.Sub(long.CreatedAt) != store.DefaultAgentTokenTTL {
		t.Fatalf("explicit invite ttl_days=90: created=%s expires=%s", long.CreatedAt, long.ExpiresAt)
	}
	if strings.Contains(ts.logs.String(), read.Token) || strings.Contains(ts.logs.String(), inv.Token) {
		t.Fatal("plaintext token appeared in console logs")
	}
}

func TestBearerDoesNotFallbackToCookie(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	w := ts.req("GET", "/api/devices", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer definitely-not-a-token")
	})
	want(t, w, 401, "invalid_token")
}

func TestAgentTokenInviteScope(t *testing.T) {
	var evs []audit.AuditEvent
	ts := newTS(t, true, withAudit(&evs))
	ts.login()
	set := ts.st.Settings()
	set.Endpoint = testEndpoint
	want(t, ts.req("PUT", "/api/settings", set), 200, "")

	// Invite is rejected unless requested; default create stays read-only.
	def, defSecret := createReadToken(t, ts, "默认")
	if len(def.Scopes) != 1 || def.Scopes[0] != store.ScopeRead {
		t.Fatalf("default scopes: %+v", def.Scopes)
	}

	inv, invSecret := createToken(t, ts, "邀请", []string{store.ScopeInvite})
	if len(inv.Scopes) != 1 || inv.Scopes[0] != store.ScopeInvite {
		t.Fatalf("invite scopes: %+v", inv.Scopes)
	}
	both, bothSecret := createToken(t, ts, "读写邀请", []string{store.ScopeRead, store.ScopeInvite})
	if len(both.Scopes) != 2 || both.Scopes[0] != store.ScopeRead || both.Scopes[1] != store.ScopeInvite {
		t.Fatalf("both scopes: %+v", both.Scopes)
	}

	// Read-only cannot invite or create a device.
	w := ts.req("POST", "/api/devices", map[string]string{"name": "家人手机"}, bearer(defSecret))
	want(t, w, 403, "forbidden")

	// Invite-only can create a pending device and issue a link invite.
	w = ts.req("POST", "/api/devices", map[string]string{"name": "家人手机"}, bearer(invSecret))
	if w.Code != http.StatusCreated {
		t.Fatalf("invite create device: %d %s", w.Code, w.Body)
	}
	dev := body[deviceView](t, w)
	if dev.ID == "" || dev.Status != store.StatusPending || dev.Name != "家人手机" {
		t.Fatalf("pending device: %+v", dev)
	}
	w = ts.req("POST", "/api/devices/"+dev.ID+"/claims", map[string]string{"kind": "link"}, bearer(invSecret))
	if w.Code != http.StatusCreated {
		t.Fatalf("invite claim: %d %s", w.Code, w.Body)
	}
	var issued createdClaim
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil {
		t.Fatalf("claim decode: %v %s", err, w.Body)
	}
	if issued.ID == "" || issued.Path == "" || !strings.HasPrefix(issued.Path, "/claim/") {
		t.Fatalf("claim issuance: %+v", issued)
	}
	if len(issued.URLs) == 0 {
		t.Fatal("claim URLs missing")
	}
	claimSecret := strings.TrimPrefix(issued.Path, "/claim/")
	if claimSecret == "" {
		t.Fatal("empty claim token")
	}

	// Invite-only cannot list devices, export, revoke, change settings, or setup.
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/devices"},
		{"GET", "/api/audit/export"},
		{"GET", "/api/status"},
		{"GET", "/api/claims"},
		{"GET", "/api/services"},
		{"GET", "/api/grants"},
		{"POST", "/api/devices/" + dev.ID + "/revoke"},
		{"PUT", "/api/settings"},
		{"POST", "/api/setup"},
		{"POST", "/api/audit/ack"},
		{"DELETE", "/api/claims/" + issued.ID},
		{"POST", "/api/claims/" + issued.ID + "/deliver"},
	} {
		reqBody := any(nil)
		if c.method != "GET" && c.method != "DELETE" {
			reqBody = map[string]any{"name": "x", "password": testPW, "endpoint": "example.com:51888", "kind": "link"}
		}
		w = ts.req(c.method, c.path, reqBody, bearer(invSecret))
		if w.Code != 403 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
		want(t, w, 403, "forbidden")
	}

	// read+invite can list devices and still invite.
	w = ts.req("GET", "/api/devices", nil, bearer(bothSecret))
	want(t, w, 200, "")
	w = ts.req("POST", "/api/devices/"+dev.ID+"/claims", map[string]string{"kind": "qr"}, bearer(bothSecret))
	// App QR delivery requires a reachable, pinned HTTPS endpoint.
	want(t, w, http.StatusConflict, "qr_unavailable")

	// Device stays pending; invite token must not have revoked it.
	devs := body[[]deviceView](t, ts.req("GET", "/api/devices", nil))
	if len(devs) != 1 || devs[0].Status != store.StatusPending {
		t.Fatalf("device mutated: %+v", devs)
	}

	logs := ts.logs.String()
	for _, secret := range []string{defSecret, invSecret, bothSecret, claimSecret} {
		if strings.Contains(logs, secret) {
			t.Fatal("plaintext token or claim secret appeared in console logs")
		}
		assertAuditSafe(t, evs, secret, inv.ID)
	}
	for _, url := range issued.URLs {
		if url != "" && strings.Contains(logs, url) {
			t.Fatal("invite URL appeared in console logs")
		}
		assertAuditSafe(t, evs, url, inv.ID)
	}
	if !hasAudit(evs, audit.ActionDeviceCreate, inv.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing device_create audit: %+v", evs)
	}
	if !hasAudit(evs, audit.ActionClaimCreate, inv.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing claim_create audit: %+v", evs)
	}
	if !hasAudit(evs, audit.ActionTokenCreate, inv.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing token_create subject audit: %+v", evs)
	}
	_ = both
	_ = def
}

func hasAudit(evs []audit.AuditEvent, action audit.Action, tokenID string, outcome audit.Outcome) bool {
	for _, e := range evs {
		if e.Action == action && e.TokenID == tokenID && e.Outcome == outcome {
			return e.Actor == audit.ActorAgent || action == audit.ActionTokenCreate || action == audit.ActionTokenRevoke || action == audit.ActionTokenSetControl || action == audit.ActionTokenPermissions
		}
	}
	return false
}

func assertAuditSafe(t *testing.T, evs []audit.AuditEvent, secret, tokenID string) {
	t.Helper()
	raw, err := json.Marshal(evs)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if secret != "" && strings.Contains(s, secret) {
		t.Fatal("plaintext secret appeared in audit events")
	}
	if strings.Contains(s, "token_hash") {
		t.Fatal("token hash field appeared in audit events")
	}
	for _, e := range evs {
		if e.TokenID != "" && (e.TokenID == secret || !strings.HasPrefix(e.TokenID, "atk_")) {
			t.Fatalf("audit TokenID is not a public id: %q", e.TokenID)
		}
		if tokenID != "" && e.TokenID == tokenID && (e.Actor != audit.ActorAgent && e.Action != audit.ActionTokenCreate && e.Action != audit.ActionTokenRevoke && e.Action != audit.ActionTokenSetControl && e.Action != audit.ActionTokenPermissions) {
			t.Fatalf("token use has unexpected actor: %+v", e)
		}
	}
}

func TestAgentTokenServiceCheckBoundaries(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, withAudit(&events))
	ts.login()
	old, secret := createToken(t, ts, "云端助手", []string{store.ScopeControl, store.ScopeRead})
	pc := mustActiveDevice(t, ts.st, "书房")
	other := mustActiveDevice(t, ts.st, "客厅")
	pair := pc.ID + "/TermService"
	const endpoint = "/api/service-checks"
	want(t, ts.req("GET", endpoint, nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("GET", endpoint, nil), 403, "forbidden")
	permissions := "/api/tokens/" + old.ID + "/permissions"
	req := agentPermissionsReq{PermissionKey: old.PermissionKey, Scopes: []string{store.ScopeServiceStatus}, DeviceIDs: []string{pc.ID}, ServiceIDs: []string{}, FolderIDs: []string{}}
	for _, bad := range [][]string{nil, {pair, pair}, {other.ID + "/TermService"}, {pc.ID + "/unknown"}, {pair + "/extra"}} {
		req.ServiceChecks = bad
		want(t, ts.req("PUT", permissions, req), 400, "invalid")
	}
	req.ServiceChecks = []string{pair}
	want(t, ts.req("PUT", permissions, req), 400, "invalid")
	first := ts.srv.beginCheckSession(pc.ID)
	second := ts.srv.beginCheckSession(pc.ID)
	first()
	w := ts.req("PUT", permissions, req)
	want(t, w, 200, "")
	now := body[agentTokenView](t, w)
	second()
	if ts.srv.checkSessionActive(pc.ID) || !ts.srv.checkTargetsAvailable(old.ID, req.ServiceChecks) ||
		ts.srv.checkTargetsAvailable(old.ID, []string{pc.ID + "/sshd"}) {
		t.Fatal("offline grants must only be retained or removed")
	}
	if len(now.ServiceChecks) != 1 || now.ServiceChecks[0] != pair || now.PermissionKey == old.PermissionKey || now.Token != "" {
		t.Fatal("permission change lost or credential exposed")
	}
	w = ts.req("GET", endpoint, nil, bearer(secret))
	want(t, w, 200, "")
	if got := body[[]serviceCheckView](t, w); len(got) != 1 || got[0] != (serviceCheckView{pc.ID, pc.Name, "TermService"}) {
		t.Fatal("wrong service check grant")
	}
	for _, path := range []string{"/api/devices", "/api/services", "/api/grants", "/api/folder-apps", endpoint + "/" + other.ID + "/TermService", endpoint + "/" + pc.ID + "/sshd"} {
		want(t, ts.req("GET", path, nil, bearer(secret)), 403, "forbidden")
	}
	want(t, ts.req("GET", endpoint+"/"+pair, nil, bearer(secret)), 502, "check_unavailable")
	if !hasAudit(events, audit.ActionTokenServiceStatus, old.ID, audit.OutcomeSuccess) || !hasAudit(events, audit.ActionTokenServiceStatus, old.ID, audit.OutcomeFailure) || !hasAudit(events, audit.ActionAccessDenied, old.ID, audit.OutcomeDenied) {
		t.Fatal("missing service-check audit")
	}
	if err := ts.st.RevokeDevice(pc.ID); err != nil {
		t.Fatal(err)
	}
	want(t, ts.req("GET", endpoint+"/"+pair, nil, bearer(secret)), 403, "forbidden")
	if len(body[[]serviceCheckView](t, ts.req("GET", endpoint, nil, bearer(secret)))) != 0 {
		t.Fatal("revoked computer still listed")
	}
}

func TestAgentTokenPermissionEditKeepsConnectionAndLimitsFolders(t *testing.T) {
	var evs []audit.AuditEvent
	ts := newTS(t, true, withAudit(&evs), withFolderBackend())
	ts.login()
	old, secret := createToken(t, ts, "家庭助手", []string{store.ScopeControl})
	d := mustActiveDevice(t, ts.st, "电脑")
	app := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "ssh", "port": 22, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22}))
	addFolder := func(name string) string {
		w := ts.req("POST", "/api/folder-apps", map[string]string{"name": name, "device_id": d.ID, "root": t.TempDir()})
		want(t, w, 201, "")
		return body[folderAppView](t, w).ID
	}
	allow, deny := addFolder("开放"), addFolder("保留")
	path := "/api/tokens/" + old.ID + "/permissions"
	req := agentPermissionsReq{PermissionKey: old.PermissionKey, Scopes: []string{store.ScopeControl, store.ScopeFilesRead}, DeviceIDs: []string{}, ServiceIDs: []string{}, FolderIDs: []string{allow}}
	want(t, ts.req("GET", "/api/folder-apps", nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("PUT", path, req, bearer(secret)), 403, "forbidden")
	// An assistant cannot self-upgrade even with the admin cookie present.
	want(t, ts.req("PUT", path, req, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+secret) }), 403, "forbidden")
	for _, key := range []string{"permission_key", "device_ids", "service_ids", "folder_ids", "scopes"} {
		bad := map[string]any{"permission_key": old.PermissionKey, "scopes": req.Scopes, "device_ids": []string{}, "service_ids": []string{}, "folder_ids": []string{allow}}
		delete(bad, key)
		want(t, ts.req("PUT", path, bad), 400, "invalid")
		bad[key] = nil
		want(t, ts.req("PUT", path, bad), 400, "invalid")
	}
	w := ts.req("PUT", path, req)
	want(t, w, 200, "")
	updated := body[agentTokenView](t, w)
	if updated.PermissionKey == "" || updated.PermissionKey == old.PermissionKey || updated.ID != old.ID || updated.Token != "" || !updated.ExpiresAt.Equal(old.ExpiresAt) || strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), "token_hash") {
		t.Fatal("edit changed identity or lifetime, reused revision or exposed credentials")
	}
	want(t, ts.req("PUT", path, req), 409, "permissions_changed")
	folders := body[[]folderAppView](t, ts.req("GET", "/api/folder-apps", nil, bearer(secret)))
	if len(folders) != 1 || folders[0].ID != allow || folders[0].Root != "" {
		t.Fatal("folder allowlist failed")
	}
	_ = addFolder("以后新增")
	services := ts.req("GET", "/api/services", nil, bearer(secret))
	want(t, services, 200, "")
	if !strings.Contains(services.Body.String(), app.ID) || !strings.Contains(services.Body.String(), allow) || strings.Contains(services.Body.String(), deny) || strings.Contains(services.Body.String(), "以后新增") {
		t.Fatal("folder selection affected ordinary apps or leaked other folders")
	}
	want(t, ts.req("GET", "/api/folder-apps/"+allow+"/files", nil, bearer(secret)), 200, "")
	want(t, ts.req("GET", "/api/folder-apps/"+deny+"/files", nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("POST", "/api/folder-apps/"+allow+"/mkdir", map[string]string{"path": "blocked"}, bearer(secret)), 403, "forbidden")
	want(t, ts.req("PUT", "/api/grants/"+d.ID+"/"+app.ID, nil, bearer(secret)), 204, "")
	req.PermissionKey, req.Scopes, req.FolderIDs = updated.PermissionKey, []string{store.ScopeRead}, []string{}
	want(t, ts.req("PUT", path, req), 200, "")
	want(t, ts.req("GET", "/api/folder-apps/"+allow+"/files", nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("DELETE", "/api/grants/"+d.ID+"/"+app.ID, nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("GET", "/api/grants", nil, bearer(secret)), 200, "")
	assertAuditSafe(t, evs, secret, old.ID)
	if !hasAudit(evs, audit.ActionTokenPermissions, old.ID, audit.OutcomeSuccess) {
		t.Fatal("missing permissions audit")
	}
	want(t, ts.req("POST", "/api/tokens/"+old.ID+"/revoke", nil), 200, "")
	want(t, ts.req("GET", "/api/devices", nil, bearer(secret)), 401, "invalid_token")
}

func TestAgentTokenPermissionChangeWhileLoadingRecords(t *testing.T) {
	for _, route := range []string{"/api/audit/records", "/api/events"} {
		t.Run(route, func(t *testing.T) {
			var edit func()
			ts := newTS(t, true, func(c *Config) {
				c.AuditLog = func() (AuditLogSnapshot, error) {
					if edit != nil {
						edit()
					}
					return AuditLogSnapshot{Records: []AuditLogRecord{{Action: "login", Outcome: "success"}}}, nil
				}
			})
			ts.login()
			old, secret := createToken(t, ts, "日志助手", []string{store.ScopeRead, store.ScopeAudit})
			edit = func() {
				if _, err := ts.st.UpdateAgentTokenPermissions(old.ID, old.PermissionKey, []string{store.ScopeInvite}, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			want(t, ts.req("GET", route, nil, bearer(secret)), 403, "forbidden")
		})
	}
}

func TestAgentTokenControlScope(t *testing.T) {
	var evs []audit.AuditEvent
	ts := newTS(t, true, withAudit(&evs))
	ts.login()
	ts.st.SetClock(ts.clk.now)

	w := ts.req("POST", "/api/tokens", map[string]any{"name": "控制", "scopes": []string{store.ScopeControl}})
	want(t, w, 200, "")
	ctl := body[agentTokenView](t, w)
	if !containsScope(ctl.Scopes, store.ScopeControl) || containsScope(ctl.Scopes, store.ScopeRead) {
		t.Fatalf("control scopes: %+v", ctl.Scopes)
	}
	if ctl.ExpiresAt.Sub(ctl.CreatedAt) != store.DefaultInviteAgentTokenTTL {
		t.Fatalf("control default TTL: created=%s expires=%s", ctl.CreatedAt, ctl.ExpiresAt)
	}
	ctlSecret := ctl.Token

	w = ts.req("POST", "/api/tokens", map[string]any{"name": "长期控制", "scopes": []string{store.ScopeControl}, "ttl_days": 90})
	want(t, w, 200, "")
	long := body[agentTokenView](t, w)
	if long.ExpiresAt.Sub(long.CreatedAt) != store.DefaultAgentTokenTTL {
		t.Fatalf("explicit control ttl_days=90: created=%s expires=%s", long.CreatedAt, long.ExpiresAt)
	}

	read, readSecret := createReadToken(t, ts, "只读")
	dev := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "书房电脑"}))
	sv := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "ssh", "port": 22, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22}))

	// Read can list apps and grants, but still cannot change grants.
	want(t, ts.req("GET", "/api/services", nil, bearer(readSecret)), 200, "")
	want(t, ts.req("GET", "/api/grants", nil, bearer(readSecret)), 200, "")
	want(t, ts.req("PUT", "/api/grants/"+dev.ID+"/"+sv.ID, nil, bearer(readSecret)), 403, "forbidden")

	// Control can list devices/apps/grants and toggle a published grant.
	want(t, ts.req("GET", "/api/devices", nil, bearer(ctlSecret)), 200, "")
	want(t, ts.req("GET", "/api/services", nil, bearer(ctlSecret)), 200, "")
	want(t, ts.req("GET", "/api/grants", nil, bearer(ctlSecret)), 200, "")
	want(t, ts.req("GET", "/api/audit/records", nil, bearer(ctlSecret)), 403, "forbidden")
	w = ts.req("PUT", "/api/grants/"+dev.ID+"/"+sv.ID, nil, bearer(ctlSecret))
	if w.Code != http.StatusNoContent {
		t.Fatalf("control add grant: %d %s", w.Code, w.Body)
	}
	grants := body[[]store.Grant](t, ts.req("GET", "/api/grants", nil, bearer(ctlSecret)))
	if len(grants) != 1 || grants[0].DeviceID != dev.ID || grants[0].ServiceID != sv.ID {
		t.Fatalf("grants after add: %+v", grants)
	}
	w = ts.req("DELETE", "/api/grants/"+dev.ID+"/"+sv.ID, nil, bearer(ctlSecret))
	if w.Code != http.StatusNoContent {
		t.Fatalf("control remove grant: %d %s", w.Code, w.Body)
	}
	grants = body[[]store.Grant](t, ts.req("GET", "/api/grants", nil, bearer(ctlSecret)))
	if len(grants) != 0 {
		t.Fatalf("grants after remove: %+v", grants)
	}

	// Control must not publish new LAN targets, change settings, or revoke family devices.
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/services", map[string]any{"name": "web", "port": 80, "proto": "tcp", "target_host": "10.0.0.2", "target_port": 80}},
		{"PUT", "/api/services/" + sv.ID, map[string]any{"name": "ssh", "port": 22, "proto": "tcp", "target_host": "10.0.0.2", "target_port": 22}},
		{"DELETE", "/api/services/" + sv.ID, nil},
		{"POST", "/api/devices/" + dev.ID + "/revoke", map[string]any{}},
		{"PUT", "/api/settings", map[string]any{"endpoint": "example.com:51888", "claim_ttl_minutes": 15}},
		{"POST", "/api/setup", map[string]any{"password": testPW}},
		{"GET", "/api/status", nil},
		{"GET", "/api/tokens", nil},
		{"POST", "/api/tokens/" + read.ID + "/control", map[string]any{"enabled": true}},
		{"POST", "/api/tokens/" + read.ID + "/revoke", map[string]any{}},
	} {
		w = ts.req(c.method, c.path, c.body, bearer(ctlSecret))
		if w.Code != 403 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
		want(t, w, 403, "forbidden")
	}
	devs := body[[]deviceView](t, ts.req("GET", "/api/devices", nil))
	if len(devs) != 1 || devs[0].Status != store.StatusPending {
		t.Fatalf("device mutated by forbidden calls: %+v", devs)
	}

	// Admin can grant and cancel control without rotating the secret.
	w = ts.req("POST", "/api/tokens/"+read.ID+"/control", map[string]any{"enabled": true})
	want(t, w, 200, "")
	updated := body[agentTokenView](t, w)
	if updated.Token != "" {
		t.Fatal("control update returned a secret")
	}
	if !containsScope(updated.Scopes, store.ScopeRead) || !containsScope(updated.Scopes, store.ScopeControl) {
		t.Fatalf("enabled scopes: %+v", updated.Scopes)
	}
	want(t, ts.req("GET", "/api/services", nil, bearer(readSecret)), 200, "")
	w = ts.req("POST", "/api/tokens/"+read.ID+"/control", map[string]any{"enabled": false})
	want(t, w, 200, "")
	updated = body[agentTokenView](t, w)
	if containsScope(updated.Scopes, store.ScopeControl) || !containsScope(updated.Scopes, store.ScopeRead) {
		t.Fatalf("cancelled scopes: %+v", updated.Scopes)
	}
	want(t, ts.req("GET", "/api/services", nil, bearer(readSecret)), 200, "")
	want(t, ts.req("PUT", "/api/grants/"+dev.ID+"/"+sv.ID, nil, bearer(readSecret)), 403, "forbidden")

	// Cancelling the last remaining scope is refused; the token stays usable.
	w = ts.req("POST", "/api/tokens/"+ctl.ID+"/control", map[string]any{"enabled": false})
	want(t, w, 400, "invalid")
	want(t, ts.req("GET", "/api/services", nil, bearer(ctlSecret)), 200, "")

	if strings.Contains(ts.logs.String(), ctlSecret) || strings.Contains(ts.logs.String(), readSecret) {
		t.Fatal("plaintext token appeared in console logs")
	}
	assertAuditSafe(t, evs, ctlSecret, ctl.ID)
	assertAuditSafe(t, evs, readSecret, read.ID)
	if !hasAudit(evs, audit.ActionTokenSetControl, read.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing control-update audit: %+v", evs)
	}
	if !hasAudit(evs, audit.ActionGrantAdd, ctl.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing agent grant_add audit: %+v", evs)
	}
	if !hasAudit(evs, audit.ActionGrantRemove, ctl.ID, audit.OutcomeSuccess) {
		t.Fatalf("missing agent grant_remove audit: %+v", evs)
	}
}

func containsScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}

func TestAgentTokenStripsLANTargets(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	_, readSecret := createReadToken(t, ts, "只读")
	w := ts.req("POST", "/api/tokens", map[string]any{"name": "控制", "scopes": []string{store.ScopeControl}})
	want(t, w, 200, "")
	ctlSecret := body[agentTokenView](t, w).Token
	target := "192.168.210.8"
	sv := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{
		"name": "ssh", "port": 22, "proto": "tcp", "target_host": target, "target_port": 2200,
	}))
	if sv.TargetHost != target || sv.TargetPort != 2200 {
		t.Fatalf("admin create should keep LAN target: %+v", sv)
	}

	admin := ts.req("GET", "/api/services", nil)
	want(t, admin, 200, "")
	if !strings.Contains(admin.Body.String(), `"target_host":"`+target+`"`) || !strings.Contains(admin.Body.String(), `"target_port":2200`) {
		t.Fatalf("admin list missing LAN target: %s", admin.Body)
	}

	for _, secret := range []string{readSecret, ctlSecret} {
		agent := ts.req("GET", "/api/services", nil, bearer(secret))
		want(t, agent, 200, "")
		raw := agent.Body.String()
		if strings.Contains(raw, "target_host") || strings.Contains(raw, "target_port") || strings.Contains(raw, target) || strings.Contains(raw, "2200") {
			t.Fatalf("agent list leaked LAN target: %s", raw)
		}
		if !strings.Contains(raw, `"name":"ssh"`) || !strings.Contains(raw, sv.ID) {
			t.Fatalf("agent list dropped published service fields: %s", raw)
		}
	}

	mounted := ts.req("GET", "/lazywolf/api/services", nil, bearer(readSecret))
	want(t, mounted, 200, "")
	if strings.Contains(mounted.Body.String(), target) || strings.Contains(mounted.Body.String(), "target_host") {
		t.Fatalf("mounted agent list leaked LAN target: %s", mounted.Body)
	}
}

func TestAgentGrantHistoryDistinguishesOfflinePendingAndRevoked(t *testing.T) {
	ts, offline := claimTS(t)
	want(t, ts.req("POST", "/api/claims/"+ts.openClaim(offline.ID, "qr").ID+"/deliver", nil), 200, "")
	pending := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "new"}))
	retired := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "old"}))
	app := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{
		"name": "books", "port": 80, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 8080,
	}))
	for _, id := range []string{offline.ID, pending.ID, retired.ID} {
		want(t, ts.req("PUT", "/api/grants/"+id+"/"+app.ID, nil), 204, "")
	}
	want(t, ts.req("POST", "/api/devices/"+retired.ID+"/revoke", nil), 200, "")

	_, secret := createReadToken(t, ts, "只读")
	devices := body[[]deviceView](t, ts.req("GET", "/api/devices", nil, bearer(secret)))
	grants := body[[]store.Grant](t, ts.req("GET", "/api/grants", nil, bearer(secret)))
	byID := make(map[string]deviceView)
	for _, d := range devices {
		byID[d.ID] = d
	}
	if len(grants) != 3 || byID[offline.ID].Online {
		t.Fatalf("expected three records including an offline device, got %d", len(grants))
	}
	expected := map[string]store.DeviceStatus{
		offline.ID: store.StatusActive, pending.ID: store.StatusPending, retired.ID: store.StatusRevoked,
	}
	for _, g := range grants {
		status, ok := expected[g.DeviceID]
		if !ok || g.ServiceID != app.ID || byID[g.DeviceID].Status != status {
			t.Fatal("grant could not be matched to a unique device with its current status")
		}
		delete(expected, g.DeviceID)
	}
}

func TestAgentTokenOmitsDeviceEndpoint(t *testing.T) {
	ts, a := claimTS(t)
	want(t, ts.req("POST", "/api/claims/"+ts.openClaim(a.ID, "qr").ID+"/deliver", nil), 200, "")
	hs := ts.clk.now().Add(-time.Minute)
	ep := "192.168.210.190:40000"
	ts.rt.mu.Lock()
	ts.rt.status.Peers = []PeerStatus{{DeviceID: a.ID, LastHandshake: &hs, Endpoint: ep}}
	ts.rt.mu.Unlock()
	ts.srv.streamOpened(a.ID)
	_, secret := createReadToken(t, ts, "只读")

	admin := ts.req("GET", "/api/devices", nil)
	want(t, admin, 200, "")
	if !strings.Contains(admin.Body.String(), ep) {
		t.Fatalf("admin device list missing endpoint: %s", admin.Body)
	}
	var found *deviceView
	for _, v := range body[[]deviceView](t, admin) {
		if v.ID == a.ID {
			cp := v
			found = &cp
		}
	}
	if found == nil || !found.Online || found.Endpoint != ep {
		t.Fatalf("admin device %+v", found)
	}

	agent := ts.req("GET", "/api/devices", nil, bearer(secret))
	want(t, agent, 200, "")
	if strings.Contains(agent.Body.String(), ep) || strings.Contains(agent.Body.String(), `"endpoint"`) {
		t.Fatalf("agent device list leaked endpoint: %s", agent.Body)
	}
	for _, v := range body[[]deviceView](t, agent) {
		if v.ID == a.ID && (!v.Online || v.Endpoint != "" || v.LastHandshake == nil) {
			t.Fatalf("agent device %+v", v)
		}
	}

	// A stopped engine must not be queried and cannot be online.
	ts.srv.cfg.Runtime = &stoppedTestRuntime{}
	stopped := ts.req("GET", "/api/devices", nil, bearer(secret))
	want(t, stopped, 200, "")
	for _, v := range body[[]deviceView](t, stopped) {
		if v.ID == a.ID && (v.Online || v.Endpoint != "" || v.LastHandshake != nil) {
			t.Fatalf("stopped engine device %+v", v)
		}
	}
}

func TestAgentTokenAllowlistEnforcement(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	devA := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "书房电脑"}))
	devB := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "客厅电视"}))
	svA := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "ssh", "port": 22, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22}))
	svB := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "web", "port": 80, "proto": "tcp", "target_host": "10.0.0.2", "target_port": 80}))
	want(t, ts.req("PUT", "/api/grants/"+devA.ID+"/"+svA.ID, nil), 204, "")
	want(t, ts.req("PUT", "/api/grants/"+devB.ID+"/"+svB.ID, nil), 204, "")

	// Read-only allowlists must work without granting control.
	read, readSecret, err := ts.st.CreateAgentTokenLimited("只读", nil, time.Time{}, []string{devA.ID}, []string{svA.ID})
	if err != nil || read.HasScope(store.ScopeControl) {
		t.Fatalf("limited read token: %v", err)
	}
	visible := body[[]deviceView](t, ts.req("GET", "/api/devices", nil, bearer(readSecret)))
	if len(visible) != 1 || visible[0].ID != devA.ID {
		t.Fatal("read token device range")
	}
	want(t, ts.req("DELETE", "/api/grants/"+devA.ID+"/"+svA.ID, nil, bearer(readSecret)), 403, "forbidden")
	want(t, ts.req("POST", "/api/tokens", map[string]any{"name": "坏", "scopes": []string{store.ScopeControl}, "device_ids": []string{"dev_ffffffffffffffff"}}), 400, "invalid")

	w := ts.req("POST", "/api/tokens", map[string]any{
		"name": "限定", "scopes": []string{store.ScopeControl},
		"device_ids": []string{devA.ID}, "service_ids": []string{svA.ID},
	})
	want(t, w, 200, "")
	limited := body[agentTokenView](t, w)
	if len(limited.DeviceIDs) != 1 || limited.DeviceIDs[0] != devA.ID || len(limited.ServiceIDs) != 1 || limited.ServiceIDs[0] != svA.ID {
		t.Fatalf("create view allowlist: %+v", limited)
	}
	secret := limited.Token

	devs := body[[]deviceView](t, ts.req("GET", "/api/devices", nil, bearer(secret)))
	if len(devs) != 1 || devs[0].ID != devA.ID {
		t.Fatalf("filtered devices: %+v", devs)
	}
	svcsRaw := ts.req("GET", "/api/services", nil, bearer(secret))
	want(t, svcsRaw, 200, "")
	if strings.Contains(svcsRaw.Body.String(), svB.ID) || strings.Contains(svcsRaw.Body.String(), "10.0.0.2") || strings.Contains(svcsRaw.Body.String(), "target_host") {
		t.Fatalf("filtered/sanitized services leaked: %s", svcsRaw.Body)
	}
	if !strings.Contains(svcsRaw.Body.String(), svA.ID) {
		t.Fatalf("allowed service missing: %s", svcsRaw.Body)
	}
	grants := body[[]store.Grant](t, ts.req("GET", "/api/grants", nil, bearer(secret)))
	if len(grants) != 1 || grants[0].DeviceID != devA.ID || grants[0].ServiceID != svA.ID {
		t.Fatalf("filtered grants: %+v", grants)
	}

	want(t, ts.req("PUT", "/api/grants/"+devB.ID+"/"+svA.ID, nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("PUT", "/api/grants/"+devA.ID+"/"+svB.ID, nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("DELETE", "/api/grants/"+devB.ID+"/"+svB.ID, nil, bearer(secret)), 403, "forbidden")
	w = ts.req("DELETE", "/api/grants/"+devA.ID+"/"+svA.ID, nil, bearer(secret))
	if w.Code != http.StatusNoContent {
		t.Fatalf("allowed grant delete: %d %s", w.Code, w.Body)
	}

	// Admin cookie lists are unfiltered.
	adminDevs := body[[]deviceView](t, ts.req("GET", "/api/devices", nil))
	if len(adminDevs) != 2 {
		t.Fatalf("admin devices filtered: %d", len(adminDevs))
	}
	adminGrants := body[[]store.Grant](t, ts.req("GET", "/api/grants", nil))
	if len(adminGrants) != 1 { // one deleted by the allowed token
		t.Fatalf("admin grants: %+v", adminGrants)
	}

	// Empty allowlist stays unrestricted, including after later enabling control.
	openTok, openSecret := createToken(t, ts, "不限", []string{store.ScopeControl})
	if len(openTok.DeviceIDs) != 0 || len(openTok.ServiceIDs) != 0 {
		t.Fatalf("unrestricted view: %+v", openTok)
	}
	allDevs := body[[]deviceView](t, ts.req("GET", "/api/devices", nil, bearer(openSecret)))
	if len(allDevs) != 2 {
		t.Fatalf("unrestricted devices: %d", len(allDevs))
	}
	want(t, ts.req("PUT", "/api/grants/"+devB.ID+"/"+svB.ID, nil, bearer(openSecret)), 204, "")
}

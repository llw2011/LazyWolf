package console

import (
	"strings"
	"testing"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

func TestAgentInterfaceParity(t *testing.T) {
	ts := newTS(t, true)
	scopes := []string{store.ScopeRead, store.ScopeControl, store.ScopeInvite, store.ScopeAudit, store.ScopeFilesRead, store.ScopeFilesWrite, store.ScopeServiceStatus, store.ScopeDashboardSnapshot}
	const device = "dev_0123456789abcdef"
	const service = "svc_0123456789abcdef"
	// Compare against the actual router and authorizer, including restricted
	// targets. A newly permitted endpoint requires discovery documentation.
	concrete := func(path string) string {
		if strings.HasPrefix(path, "/service-checks/") {
			path = strings.ReplaceAll(path, "{service}", "TermService")
		}
		path = strings.ReplaceAll(path, "/devices/{id}", "/devices/"+device)
		return strings.NewReplacer("{id}", service, "{device}", device, "{device_id}", device, "{service}", service).Replace(path)
	}
	for mask := 1; mask < 1<<len(scopes); mask++ {
		var tok store.AgentToken
		for i, scope := range scopes {
			if mask&(1<<i) != 0 {
				tok.Scopes = append(tok.Scopes, scope)
			}
		}
		if tok.HasScope(store.ScopeServiceStatus) {
			tok.ServiceChecks = []string{device + "/TermService"}
		}
		if tok.HasScope(store.ScopeDashboardSnapshot) {
			tok.DashboardChecks = []string{service + "/" + strings.Repeat("b", 64)}
		}
		for _, restricted := range []bool{false, true} {
			if restricted {
				tok.DeviceIDs, tok.FolderIDs = []string{device}, []string{service}
			}
			seen := map[string]bool{}
			for _, entry := range agentInterfacesFor(tok).Interfaces {
				key := entry.Method + " " + concrete(entry.Path)
				if seen[key] || entry.Usage == "" || strings.Contains(entry.Path+entry.Usage, device) || strings.Contains(entry.Path+entry.Usage, service) {
					t.Fatalf("duplicate, undocumented or leaking entry %q", key)
				}
				seen[key] = true
			}
			for _, route := range ts.srv.routes {
				if route.path == "/api/agent/interfaces" {
					continue
				}
				path := concrete(strings.TrimPrefix(route.path, "/api"))
				key := route.method + " " + path
				if allowed := agentTokenAllows(tok, route.method, "/api"+path); seen[key] != allowed {
					t.Fatalf("mask=%d restricted=%v %q allowed=%v", mask, restricted, key, allowed)
				}
				delete(seen, key)
			}
			if len(seen) != 0 {
				t.Fatalf("unregistered endpoints: %v", seen)
			}
		}
	}
}

func TestAgentInterfaceDiscovery(t *testing.T) {
	var evs []audit.AuditEvent
	ts := newTS(t, true, withAudit(&evs))
	ts.login()
	token, secret := createReadToken(t, ts, "identity-private")
	const manifest = "/api/agent/interfaces"
	const targets = "/api/agent/invite-targets"
	want(t, ts.req("GET", manifest, nil), 403, "forbidden")
	want(t, ts.req("GET", targets, nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("POST", manifest, nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("GET", manifest+"?id=test", nil, bearer(secret)), 400, "invalid")
	want(t, ts.req("GET", manifest, map[string]string{"id": "test"}, bearer(secret)), 400, "invalid")
	catalog := func() string {
		t.Helper()
		w := ts.req("GET", "/lazywolf"+manifest, nil, bearer(secret))
		want(t, w, 200, "")
		if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || body[agentCatalog](t, w).Version != 1 {
			t.Fatal("uncacheable discovery v1 required")
		}
		raw := w.Body.String()
		for _, key := range []string{secret, token.ID, token.Name, token.PermissionKey, "token_hash", "scopes", "device_ids"} {
			if key != "" && strings.Contains(raw, key) {
				t.Fatal("discovery leaked stored data")
			}
		}
		return raw
	}
	before := catalog()
	for _, text := range []string{"device_id", "service_id", "active", "离线也计入", "pending", "revoked"} {
		if !strings.Contains(before, text) {
			t.Fatalf("missing current/historical grant rule %q", text)
		}
	}
	if strings.Contains(before, "claims") || !hasAudit(evs, audit.ActionTokenInterfaces, token.ID, audit.OutcomeSuccess) {
		t.Fatal("wrong catalog or missing audit")
	}
	active := mustActiveDevice(t, ts.st, "active")
	pending, err := ts.st.AddDevice("selected")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ts.st.AddDevice("other"); err != nil {
		t.Fatal(err)
	}
	perms := agentPermissionsReq{PermissionKey: token.PermissionKey, Scopes: []string{store.ScopeInvite}, DeviceIDs: []string{pending.ID, active.ID}, ServiceIDs: []string{}, FolderIDs: []string{}}
	w := ts.req("PUT", "/api/tokens/"+token.ID+"/permissions", perms)
	want(t, w, 200, "")
	after := catalog()
	if strings.Contains(after, pending.ID) || strings.Contains(after, "grants") || !strings.Contains(after, "invite-targets") || !strings.Contains(after, "qrs[].png") {
		t.Fatal("catalog did not follow invitation restrictions")
	}
	want(t, ts.req("GET", "/api/devices", nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("POST", "/api/devices", nil, bearer(secret)), 403, "forbidden")
	w = ts.req("GET", targets, nil, bearer(secret))
	want(t, w, 200, "")
	if ids := body[[]string](t, w); len(ids) != 1 || ids[0] != pending.ID || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("invitation target escaped allowlist")
	}
	want(t, ts.req("POST", "/api/tokens/"+token.ID+"/revoke", map[string]string{}), 200, "")
	want(t, ts.req("GET", manifest, nil, bearer(secret)), 401, "invalid_token")
	want(t, ts.req("GET", targets, nil, bearer(secret)), 401, "invalid_token")
}

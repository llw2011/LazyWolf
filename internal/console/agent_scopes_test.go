package console

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/folderfs"
	"lazywolf/internal/store"
)

func TestAgentAppAccessAndIndependentFolders(t *testing.T) {
	var snap AuditLogSnapshot
	ts := newTS(t, true, withFolderBackend(), func(c *Config) {
		c.AuditLog = func() (AuditLogSnapshot, error) { return snap, nil }
	})
	ts.st.SetClock(ts.clk.now)
	ts.login()
	dev := mustActiveDevice(t, ts.st, "书房")
	app := func(name string, port uint16) store.Service {
		t.Helper()
		sv, err := ts.st.AddService(store.Service{Name: name, Port: port, Proto: "tcp", TargetHost: "127.0.0.1", TargetPort: port})
		if err != nil {
			t.Fatal(err)
		}
		if err := ts.st.AddGrant(dev.ID, sv.ID); err != nil {
			t.Fatal(err)
		}
		return sv
	}
	folder := func(name string) store.Service {
		t.Helper()
		sv, err := ts.st.AddFolderApp(name, dev.ID, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return sv
	}
	a, b := app("图书馆", 80), app("相册", 81)
	f, hidden := folder("共享"), folder("保留")
	now := ts.clk.now()
	snap = AuditLogSnapshot{Skipped: 3, Records: []AuditLogRecord{
		{Time: now, Action: string(audit.ActionGrantAdd), Outcome: "success", DeviceID: dev.ID, ServiceID: a.ID},
		{Time: now, Action: string(audit.ActionGrantAdd), Outcome: "success", DeviceID: dev.ID, ServiceID: b.ID},
		{Time: now, Action: string(audit.ActionFolderWrite), Outcome: "success", DeviceID: dev.ID, ServiceID: f.ID},
		{Time: now, Action: string(audit.ActionFolderWrite), Outcome: "success", DeviceID: dev.ID, ServiceID: hidden.ID},
		{Time: now, Action: string(audit.ActionGrantRemove), Outcome: "success", DeviceID: dev.ID, ServiceID: hidden.ID},
		{Time: now, Action: string(audit.ActionFolderPropose), Outcome: "success", DeviceID: dev.ID},
		{Time: now, Action: string(audit.ActionFolderReject), Outcome: "success"},
	}}

	for _, tc := range []struct {
		mode            string
		selection, apps []string
	}{
		{"none", []string{}, nil},
		{"selected", []string{a.ID}, []string{a.ID}},
		{"all", []string{}, []string{a.ID, b.ID}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			w := ts.req("POST", "/api/tokens", map[string]any{
				"name": tc.mode, "scopes": []string{store.ScopeControl, store.ScopeFilesWrite, store.ScopeAudit},
				"app_access": tc.mode, "service_ids": tc.selection, "folder_ids": []string{f.ID},
			})
			if w.Code != 200 {
				t.Fatalf("create status %d", w.Code)
			}
			view := body[agentTokenView](t, w)
			if view.AppAccess != tc.mode || !slices.Equal(view.ServiceIDs, tc.selection) || !slices.Equal(view.FolderIDs, []string{f.ID}) {
				t.Fatal("incorrect app and folder selection in response")
			}
			auth := bearer(view.Token)
			w = ts.req("GET", "/lazywolf/api/services", nil, auth)
			want(t, w, 200, "")
			services := body[[]agentServiceView](t, w)
			if len(services) != len(tc.apps)+1 || !strings.Contains(w.Body.String(), f.ID) || strings.Contains(w.Body.String(), "folder_root") {
				t.Fatal("incorrect service list or private root exposed")
			}
			for _, sv := range services {
				if sv.ID != f.ID && !slices.Contains(tc.apps, sv.ID) {
					t.Fatal("service list exposed a hidden resource")
				}
			}
			folders := body[[]folderAppView](t, ts.req("GET", "/api/folder-apps", nil, auth))
			if len(folders) != 1 || folders[0].ID != f.ID || folders[0].Root != "" {
				t.Fatal("folder visibility followed the ordinary app range")
			}
			file := "/api/folder-apps/" + f.ID + "/file?path=test.txt"
			binary := header("Content-Type", "application/octet-stream")
			want(t, ts.req("PUT", file, tc.mode, auth, binary), 204, "")
			if got := ts.req("GET", file, nil, auth); got.Code != 200 || got.Body.String() != tc.mode {
				t.Fatal("cannot read back authorized file")
			}
			denied := strings.Replace(file, f.ID, hidden.ID, 1)
			want(t, ts.req("PUT", denied, "blocked", auth, binary), 403, "forbidden")
			want(t, ts.req("GET", denied, nil, auth), 403, "forbidden")

			grants := body[[]store.Grant](t, ts.req("GET", "/api/grants", nil, auth))
			events := getEvents(t, ts, "", view.Token).Events
			if len(grants) != len(tc.apps) || len(events) != len(tc.apps) {
				t.Fatal("wrong grant or event count")
			}
			for i, g := range grants {
				if !slices.Contains(tc.apps, g.ServiceID) || !slices.Contains(tc.apps, events[i].ServiceID) {
					t.Fatal("wrong grant or event visibility")
				}
			}
			for _, id := range []string{a.ID, b.ID, f.ID, hidden.ID} {
				code := 403
				if slices.Contains(tc.apps, id) {
					code = 204
				}
				path := "/api/grants/" + dev.ID + "/" + id
				want(t, ts.req("DELETE", path, nil, auth), code, "")
				want(t, ts.req("PUT", path, nil, auth), code, "")
			}
			for _, filter := range []string{"", "?q=保留"} {
				records := body[auditRecordsResponse](t, ts.req("GET", "/api/audit/records"+filter, nil, auth))
				if !records.Available || records.Operations != len(tc.apps)+1 || records.Skipped != 0 {
					t.Fatal("audit counts included hidden resources")
				}
				if filter != "" && (records.Total != 0 || len(records.Recent) != 0) {
					t.Fatal("hidden folder matched audit query")
				}
				if filter == "" && (len(records.Recent) != len(tc.apps)+1 || records.Recent[0].ServiceName != f.Name) {
					t.Fatal("wrong folder in audit records")
				}
			}
			catalog := ts.req("GET", "/api/agent/interfaces", nil, auth)
			want(t, catalog, 200, "")
			for _, key := range []string{"/grants/{device}/{service}", "grant_add", "grant_remove"} {
				if strings.Contains(catalog.Body.String(), key) != (tc.mode != "none") {
					t.Fatal("grant discovery did not match permissions")
				}
			}
		})
	}
}

func TestAgentAppAccessLegacyEditAndDiscovery(t *testing.T) {
	ts := newTS(t, true, withFolderBackend())
	ts.st.SetClock(ts.clk.now)
	ts.login()
	dev := mustActiveDevice(t, ts.st, "电脑")
	app, err := ts.st.AddService(store.Service{Name: "应用", Port: 80, Proto: "tcp", TargetHost: "127.0.0.1", TargetPort: 80})
	if err != nil {
		t.Fatal(err)
	}
	f, err := ts.st.AddFolderApp("资料", dev.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []any{
		map[string]any{"name": "错误", "app_access": nil},
		map[string]any{"name": "错误", "app_access": ""},
		map[string]any{"name": "错误", "app_access": "unexpected"},
		map[string]any{"name": "错误", "app_access": "selected", "service_ids": []string{}},
		map[string]any{"name": "错误", "app_access": "selected", "service_ids": []string{f.ID}},
		map[string]any{"name": "错误", "app_access": "none", "service_ids": []string{app.ID}},
		map[string]any{"name": "错误", "app_access": "all", "service_ids": []string{app.ID}},
		`{"name":"错误","app_access":"none","app_access":"all"}`,
	} {
		if w := ts.req("POST", "/api/tokens", bad); w.Code != 400 {
			t.Fatalf("invalid selection returned %d", w.Code)
		}
	}
	// Omitted app_access retains the old intersection. A token limited to an
	// ordinary app cannot read folders until an explicit permission edit.
	scopes := []string{store.ScopeRead, store.ScopeFilesRead}
	w := ts.req("POST", "/api/tokens", map[string]any{"name": "旧助手", "scopes": scopes, "service_ids": []string{app.ID}})
	if w.Code != 200 || strings.Contains(w.Body.String(), "app_access") {
		t.Fatal("legacy request changed")
	}
	old := body[agentTokenView](t, w)
	auth := bearer(old.Token)
	files := "/api/folder-apps/" + f.ID + "/files"
	want(t, ts.req("GET", files, nil, auth), 403, "forbidden")
	path := "/api/tokens/" + old.ID + "/permissions"
	edit := agentPermissionsReq{PermissionKey: old.PermissionKey, Scopes: scopes, DeviceIDs: []string{}, ServiceIDs: []string{}, FolderIDs: []string{}, AppAccess: "none"}
	w = ts.req("PUT", path, edit)
	want(t, w, 200, "")
	updated := body[agentTokenView](t, w)
	if updated.AppAccess != "none" || updated.PermissionKey == old.PermissionKey || updated.Token != "" || updated.ID != old.ID {
		t.Fatal("edit failed to replace the permission snapshot")
	}
	want(t, ts.req("PUT", path, edit), 409, "permissions_changed")
	edit.PermissionKey, edit.AppAccess = updated.PermissionKey, ""
	want(t, ts.req("PUT", path, edit), 400, "invalid")
	want(t, ts.req("GET", files, nil, auth), 200, "")
	catalog := body[agentCatalog](t, ts.req("GET", "/api/agent/interfaces", nil, auth))
	for _, entry := range catalog.Interfaces {
		if entry.Method != "GET" {
			t.Fatal("read-only token advertised a mutation")
		}
	}
	w = ts.req("POST", "/api/tokens/"+old.ID+"/control", map[string]bool{"enabled": true})
	want(t, w, 200, "")
	edit.PermissionKey = body[agentTokenView](t, w).PermissionKey
	tokens := body[[]agentTokenView](t, ts.req("GET", "/api/tokens", nil))
	if len(tokens) != 1 || tokens[0].AppAccess != "none" || tokens[0].Token != "" {
		t.Fatal("control toggle or token list lost app range")
	}
	want(t, ts.req("PUT", "/api/grants/"+dev.ID+"/"+app.ID, nil, auth), 403, "forbidden")

	// No folder list means all eligible folders, regardless of the ordinary
	// app range. A proposal still requires both ranges to be unrestricted.
	edit.Scopes = []string{store.ScopeRead, store.ScopeFilesWrite}
	for _, mode := range []store.AppAccessInput{"none", "selected", "all"} {
		edit.AppAccess, edit.ServiceIDs = mode, []string{}
		if mode == "selected" {
			edit.ServiceIDs = []string{app.ID}
		}
		w = ts.req("PUT", path, edit)
		want(t, w, 200, "")
		edit.PermissionKey = body[agentTokenView](t, w).PermissionKey
		want(t, ts.req("GET", files, nil, auth), 200, "")
		catalog := body[agentCatalog](t, ts.req("GET", "/api/agent/interfaces", nil, auth))
		canPropose := slices.ContainsFunc(catalog.Interfaces, func(i agentInterface) bool {
			return i.Method == "POST" && i.Path == "/folder-apps"
		})
		if canPropose != (mode == "all") {
			t.Fatalf("wrong proposal discovery for %s", mode)
		}
		code := 403
		if canPropose {
			code = 202
		}
		want(t, ts.req("POST", "/api/folder-apps", map[string]string{"name": "新资料", "device_id": dev.ID, "root": t.TempDir()}, auth), code, "")
	}
}

func scopedAgent(t *testing.T, ts *tsrv, scopes, devices, services []string) string {
	t.Helper()
	ts.st.SetClock(ts.clk.now)
	_, secret, err := ts.st.CreateAgentTokenLimited("限制测试", scopes, time.Time{}, devices, services)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func TestAgentScopeIndependentPermissions(t *testing.T) {
	ts := newTS(t, true, withFolderBackend())
	ts.login()
	d := mustActiveDevice(t, ts.st, "电脑")
	folder, err := ts.st.AddFolderApp("共享", d.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{store.ScopeRead, store.ScopeControl, store.ScopeInvite, store.ScopeAudit, store.ScopeFilesRead, store.ScopeFilesWrite} {
		t.Run(scope, func(t *testing.T) {
			secret := scopedAgent(t, ts, []string{scope}, nil, nil)
			inventory := scope == store.ScopeRead || scope == store.ScopeControl
			files := scope == store.ScopeFilesRead || scope == store.ScopeFilesWrite
			for path, allowed := range map[string]bool{
				"/devices":                              inventory,
				"/services":                             inventory,
				"/grants":                               inventory,
				"/events":                               inventory || scope == store.ScopeInvite,
				"/folder-apps":                          files,
				"/folder-apps/" + folder.ID + "/files":  files,
				"/folder-apps/" + folder.ID + "/status": files,
				"/audit/records":                        scope == store.ScopeAudit,
				"/audit/export":                         false,
				"/settings":                             false,
				"/tokens":                               false,
			} {
				code := http.StatusForbidden
				if allowed {
					code = http.StatusOK
				}
				got := ts.req("GET", "/lazywolf/api"+path, nil, bearer(secret))
				if got.Code != code {
					t.Fatalf("GET %s returned %d, want %d", path, got.Code, code)
				}
				if path == "/services" && strings.Contains(got.Body.String(), folder.ID) {
					t.Fatal("implicit access to a folder app")
				}
			}
			// A file app cannot be shared indirectly by a normal grant.
			code := http.StatusForbidden
			if scope == store.ScopeControl {
				code = http.StatusBadRequest
			}
			if got := ts.req("PUT", "/api/grants/"+d.ID+"/"+folder.ID, nil, bearer(secret)); got.Code != code || len(ts.st.Grants()) != 0 {
				t.Fatalf("folder app grant returned %d", got.Code)
			}
		})
	}
}

func TestAgentScopeBinaryFilesAndHostLimits(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, withFolderBackend(), withAudit(&events))
	ts.login()
	a := mustActiveDevice(t, ts.st, "桌面")
	b := mustActiveDevice(t, ts.st, "笔记本")
	first, err := ts.st.AddFolderApp("公开资料", a.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	second, err := ts.st.AddFolderApp("私人资料", b.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	secret := scopedAgent(t, ts, []string{store.ScopeRead, store.ScopeFilesWrite}, []string{a.ID}, nil)
	for _, path := range []string{"/api/folder-apps", "/api/services"} {
		got := ts.req("GET", path, nil, bearer(secret))
		raw := got.Body.String()
		if got.Code != 200 || !strings.Contains(raw, first.ID) || strings.Contains(raw, second.ID) ||
			strings.Contains(raw, b.ID) || strings.Contains(raw, `"root"`) || strings.Contains(raw, `"folder_root"`) {
			t.Fatalf("unexpected folder visibility at %s", path)
		}
	}
	binary := func(r *http.Request) { r.Header.Set("Content-Type", "application/octet-stream") }
	const data = "\x00\xff\x80\x7f\x00\r\n"
	base := "/lazywolf/api/folder-apps/" + first.ID
	file := base + "/file?path=blob.bin"
	want(t, ts.req("PUT", file, data, bearer(secret), binary), 204, "")
	if last := events[len(events)-1]; last.Action != audit.ActionFolderWrite || last.Outcome != audit.OutcomeSuccess ||
		last.DeviceID != a.ID || last.ServiceID != first.ID {
		t.Fatal("file upload audit outcome or subject missing")
	}
	for _, scope := range []string{store.ScopeRead, store.ScopeControl, store.ScopeFilesRead} {
		other := scopedAgent(t, ts, []string{scope}, nil, nil)
		want(t, ts.req("PUT", file, data, bearer(other), binary), 403, "forbidden")
		want(t, ts.req("DELETE", file, nil, bearer(other)), 403, "forbidden")
	}
	svcLimited := scopedAgent(t, ts, []string{store.ScopeFilesWrite}, nil, []string{second.ID})
	want(t, ts.req("PUT", file, data, bearer(svcLimited), binary), 403, "forbidden")
	want(t, ts.req("POST", "/api/folder-apps", map[string]string{"name": "新应用", "device_id": b.ID, "root": t.TempDir()}, bearer(svcLimited)), 403, "forbidden")
	hiddenFile := strings.Replace(file, first.ID, second.ID, 1)
	want(t, ts.req("GET", hiddenFile, nil, bearer(secret)), 403, "forbidden")
	want(t, ts.req("PUT", hiddenFile, data, bearer(secret), binary), 403, "forbidden")
	want(t, ts.req("POST", "/api/folder-apps", map[string]string{"name": "跨设备", "device_id": b.ID, "root": t.TempDir()}, bearer(secret)), 403, "forbidden")
	if len(ts.st.FolderProposals()) > 0 {
		t.Fatal("out-of-scope folder proposal persisted")
	}
	want(t, ts.req("PUT", file, data, bearer(secret), binary, func(r *http.Request) {
		r.ContentLength = folderfs.MaxFileBytes + 1
	}), 413, "too_large")
	for _, route := range []struct{ method, path string }{
		{"POST", base + "/mkdir"}, {"PUT", base + "/files"}, {"POST", file}, {"PUT", "/api/settings"}, {"PUT", base + "/file/extra"},
	} {
		want(t, ts.req(route.method, route.path, data, bearer(secret), binary), 415, "content_type")
	}
	want(t, ts.req("PUT", file, data, bearer(secret), func(r *http.Request) {
		r.Header.Set("Content-Type", "text/plain")
	}), 415, "content_type")
	// An administrator cookie alone still uses the normal JSON + CSRF route.
	want(t, ts.req("PUT", file, data, binary), 415, "content_type")
	got := ts.req("GET", file, nil, bearer(secret))
	if got.Code != http.StatusOK || got.Body.String() != data {
		t.Fatal("binary data did not survive a round trip")
	}
}

func TestAgentScopeAuditEventsAndInvitation(t *testing.T) {
	var snap AuditLogSnapshot
	ts := newTS(t, true, func(c *Config) {
		c.AuditLog = func() (AuditLogSnapshot, error) { return snap, nil }
	})
	ts.login()
	if _, _, err := ts.st.SetEndpointIfEmpty(testEndpoint); err != nil {
		t.Fatal(err)
	}
	a := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "甲"}))
	b := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "乙"}))
	svc, err := ts.st.AddService(store.Service{Name: "图书馆", Port: 80, Proto: "tcp", TargetHost: "127.0.0.1", TargetPort: 80})
	if err != nil {
		t.Fatal(err)
	}
	other, err := ts.st.AddService(store.Service{Name: "相册", Port: 81, Proto: "tcp", TargetHost: "127.0.0.1", TargetPort: 81})
	if err != nil {
		t.Fatal(err)
	}
	now := ts.clk.now()
	snap = AuditLogSnapshot{Skipped: 10, Records: []AuditLogRecord{
		{Time: now.Add(-time.Hour), Action: "login"},
		{Time: now.Add(-time.Minute), Kind: "audit", Action: string(audit.ActionGrantAdd), Outcome: "success", DeviceID: a.ID, ServiceID: svc.ID},
		{Time: now, Kind: "audit", Action: string(audit.ActionGrantAdd), Outcome: "success", DeviceID: a.ID, ServiceID: other.ID},
		{Time: now, Kind: "audit", Action: string(audit.ActionGrantAdd), Outcome: "success", DeviceID: b.ID, ServiceID: svc.ID},
		{Time: now, Kind: "audit", Action: string(audit.ActionClaimDeliver), Outcome: "success", DeviceID: b.ID},
	}}
	secret := scopedAgent(t, ts, []string{store.ScopeRead, store.ScopeAudit, store.ScopeInvite}, []string{a.ID}, []string{svc.ID})
	for _, suffix := range []string{"", "?limit=100", "?q=相册"} {
		got := body[auditRecordsResponse](t, ts.req("GET", "/api/audit/records"+suffix, nil, bearer(secret)))
		if got.Operations != 1 || got.Skipped != 0 || got.FirstAt == nil || got.LastAt == nil ||
			!got.FirstAt.Equal(snap.Records[1].Time) || !got.LastAt.Equal(*got.FirstAt) {
			t.Fatal("audit statistics leaked other devices or global events")
		}
		if strings.Contains(suffix, "?q=") {
			if len(got.Recent) != 0 || got.Total != 0 {
				t.Fatal("out-of-scope search matched")
			}
		} else if len(got.Recent) != 1 || got.Recent[0].DeviceName != a.Name || got.Recent[0].ServiceName != svc.Name {
			t.Fatal("unexpected audit visibility")
		}
	}
	if got := getEvents(t, ts, "", secret); len(got.Events) != 1 || got.Events[0].DeviceID != a.ID || got.Events[0].ServiceID != svc.ID {
		t.Fatal("unexpected event visibility")
	}
	want(t, ts.req("POST", "/api/devices", map[string]string{"name": "丙"}, bearer(secret)), 403, "forbidden")
	want(t, ts.req("POST", "/api/devices/"+b.ID+"/claims", map[string]string{"kind": "link"}, bearer(secret)), 403, "forbidden")
	if got := ts.req("POST", "/api/devices/"+a.ID+"/claims", map[string]string{"kind": "link"}, bearer(secret)); got.Code != http.StatusCreated {
		t.Fatalf("allowed invite status %d", got.Code)
	}
	if len(ts.st.Devices()) != 2 || len(ts.st.Claims()) != 1 {
		t.Fatal("unexpected invitation or device")
	}
}

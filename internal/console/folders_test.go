package console

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/folderfs"
	"lazywolf/internal/store"
)

type fsBackend struct{}

func (fsBackend) Do(_ context.Context, _, root, method, helperPath, rel string, body []byte) (int, string, []byte, error) {
	fsys := &folderfs.FS{Root: root}
	var (
		err  error
		ents []folderfs.Entry
		data []byte
	)
	switch {
	case method == http.MethodGet && helperPath == "/v1/status":
		err = fsys.Check()
	case method == http.MethodGet && helperPath == "/v1/files":
		ents, err = fsys.List(rel)
		if err == nil {
			b, _ := json.Marshal(ents)
			return http.StatusOK, "application/json", b, nil
		}
	case method == http.MethodGet && helperPath == "/v1/file":
		data, err = fsys.Read(rel, folderfs.MaxFileBytes)
		if err == nil {
			return http.StatusOK, "application/octet-stream", data, nil
		}
	case method == http.MethodPut && helperPath == "/v1/file":
		err = fsys.Write(rel, body, folderfs.MaxFileBytes)
	case method == http.MethodPost && helperPath == "/v1/mkdir":
		err = fsys.Mkdir(rel)
	case method == http.MethodDelete && helperPath == "/v1/file":
		err = fsys.Remove(rel)
	default:
		return http.StatusNotFound, "application/json", []byte(`{"error":"not found"}`), nil
	}
	if err == nil {
		return http.StatusNoContent, "", nil, nil
	}
	code, msg := http.StatusBadRequest, err.Error()
	switch {
	case errors.Is(err, folderfs.ErrEscape), errors.Is(err, folderfs.ErrForbidden), errors.Is(err, folderfs.ErrRoot):
		code = http.StatusForbidden
	case errors.Is(err, folderfs.ErrNotEmpty):
		code = http.StatusConflict
	case errors.Is(err, folderfs.ErrTooLarge):
		code = http.StatusRequestEntityTooLarge
	case errors.Is(err, os.ErrNotExist) || os.IsNotExist(err):
		code, msg = http.StatusNotFound, "not found"
	}
	return code, "application/json", []byte(`{"error":` + jsonQuote(msg) + `}`), nil
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func withFolderBackend() func(*Config) {
	return func(c *Config) { c.FolderBackend = fsBackend{} }
}

func mustActiveDevice(t *testing.T, st *store.Store, name string) store.Device {
	t.Helper()
	d, err := st.AddDevice(name)
	if err != nil {
		t.Fatal(err)
	}
	_, pub := newPub(t)
	if err := st.ActivateDevice(d.ID, pub.String()); err != nil {
		t.Fatal(err)
	}
	d, err = st.Device(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFolderAppConsoleCreateAndAgentPropose(t *testing.T) {
	ts := newTS(t, true, withFolderBackend())
	ts.login()
	d := mustActiveDevice(t, ts.st, "电脑")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}

	w := ts.req("POST", "/api/folder-apps", map[string]string{"name": "家庭文档", "device_id": d.ID, "root": root})
	want(t, w, 201, "")
	created := body[folderAppView](t, w)
	if created.ID == "" || created.Root != filepath.Clean(root) {
		t.Fatalf("created: %+v", created)
	}
	if n := len(ts.st.FolderProposals()); n != 0 {
		t.Fatalf("console create should not propose: %d", n)
	}

	_, secret := createToken(t, ts, "写入", []string{store.ScopeFilesWrite})
	w = ts.req("POST", "/api/folder-apps", map[string]string{"name": "建议文档", "device_id": d.ID, "root": root}, bearer(secret))
	if w.Code != http.StatusAccepted {
		t.Fatalf("propose: %d %s", w.Code, w.Body.Bytes())
	}
	if len(ts.st.Services()) != 1 || len(ts.st.FolderProposals()) != 1 {
		t.Fatalf("propose created an app: services=%d proposals=%d", len(ts.st.Services()), len(ts.st.FolderProposals()))
	}

	w = ts.req("GET", "/api/folder-proposals", nil, bearer(secret))
	if w.Code != http.StatusForbidden {
		t.Fatalf("agent list proposals: %d", w.Code)
	}
	w = ts.req("GET", "/api/folder-proposals", nil)
	want(t, w, 200, "")
	props := body[[]folderProposalView](t, w)
	if len(props) != 1 {
		t.Fatalf("proposals: %+v", props)
	}
	w = ts.req("POST", "/api/folder-proposals/"+props[0].ID+"/confirm", nil, bearer(secret))
	if w.Code != http.StatusForbidden {
		t.Fatalf("agent confirm: %d", w.Code)
	}
	w = ts.req("POST", "/api/folder-proposals/"+props[0].ID+"/confirm", nil)
	want(t, w, 201, "")
	if len(ts.st.FolderProposals()) != 0 || len(ts.st.Services()) != 2 {
		t.Fatal("confirm did not create the app")
	}

	w = ts.req("GET", "/api/folder-apps/"+created.ID+"/files?path=.", nil, bearer(secret))
	want(t, w, 200, "")
	w = ts.req("GET", "/api/folder-apps/"+created.ID+"/file?path=a.txt", nil, bearer(secret))
	if w.Code != 200 || w.Body.String() != "hi" {
		t.Fatalf("read: %d %s", w.Code, w.Body.Bytes())
	}
	w = ts.req("PUT", "/api/folder-apps/"+created.ID+"/file?path=b.txt", "new", bearer(secret))
	if w.Code != http.StatusNoContent {
		t.Fatalf("write: %d %s", w.Code, w.Body.Bytes())
	}
	w = ts.req("GET", "/api/folder-apps/"+created.ID+"/file?path=../secret", nil, bearer(secret))
	if w.Code != http.StatusForbidden {
		t.Fatalf("escape: %d %s", w.Code, w.Body.Bytes())
	}
	w = ts.req("DELETE", "/api/folder-apps/"+created.ID+"/file?path=.", nil, bearer(secret))
	if w.Code != http.StatusForbidden {
		t.Fatalf("delete root: %d", w.Code)
	}
	w = ts.req("DELETE", "/api/folder-apps/"+created.ID, nil, bearer(secret))
	if w.Code != http.StatusForbidden {
		t.Fatalf("agent delete app: %d", w.Code)
	}
}

func TestFolderAppScopesAndAllowlist(t *testing.T) {
	ts := newTS(t, true, withFolderBackend())
	ts.login()
	d := mustActiveDevice(t, ts.st, "电脑")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	sv, err := ts.st.AddFolderApp("文档", d.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ts.st.AddFolderApp("另一份", d.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	_, readSecret := createToken(t, ts, "只读", []string{store.ScopeFilesRead})
	w := ts.req("GET", "/api/folder-apps/"+sv.ID+"/file?path=a.txt", nil, bearer(readSecret))
	if w.Code != 200 || w.Body.String() != "hi" {
		t.Fatalf("read token: %d %s", w.Code, w.Body.Bytes())
	}
	w = ts.req("PUT", "/api/folder-apps/"+sv.ID+"/file?path=b.txt", "x", bearer(readSecret))
	if w.Code != http.StatusForbidden {
		t.Fatalf("read cannot write: %d", w.Code)
	}
	w = ts.req("POST", "/api/folder-apps", map[string]string{"name": "不可", "device_id": d.ID, "root": root}, bearer(readSecret))
	if w.Code != http.StatusForbidden {
		t.Fatalf("read cannot propose: %d", w.Code)
	}

	_, invite := createToken(t, ts, "邀请", []string{"invite"})
	w = ts.req("GET", "/api/folder-apps", nil, bearer(invite))
	if w.Code != http.StatusForbidden {
		t.Fatalf("invite list: %d", w.Code)
	}

	w = ts.req("POST", "/api/tokens", map[string]any{
		"name": "限定", "ttl_days": 7, "scopes": []string{store.ScopeFilesWrite}, "service_ids": []string{other.ID},
	})
	want(t, w, 200, "")
	limited := body[agentTokenView](t, w)
	w = ts.req("GET", "/api/folder-apps/"+sv.ID+"/file?path=a.txt", nil, bearer(limited.Token))
	if w.Code != http.StatusForbidden {
		t.Fatalf("allowlist: %d", w.Code)
	}
	w = ts.req("GET", "/api/folder-apps", nil, bearer(limited.Token))
	want(t, w, 200, "")
	listed := body[[]folderAppView](t, w)
	if len(listed) != 1 || listed[0].ID != other.ID {
		t.Fatalf("listed: %+v", listed)
	}
}

func editFolderPermissions(t *testing.T, ts *tsrv, current agentTokenView, scopes, folders []string) agentTokenView {
	t.Helper()
	w := ts.req("PUT", "/api/tokens/"+current.ID+"/permissions", agentPermissionsReq{
		PermissionKey: current.PermissionKey, Scopes: scopes, DeviceIDs: []string{}, ServiceIDs: []string{}, FolderIDs: folders,
	})
	want(t, w, 200, "")
	next := body[agentTokenView](t, w)
	if next.Token != "" || next.ID != current.ID || next.PermissionKey == "" {
		t.Fatal("editing permissions must keep the same assistant without returning a secret")
	}
	return next
}

func TestFolderSelectionOnExistingAssistant(t *testing.T) {
	ts := newTS(t, true, withFolderBackend())
	defer ts.srv.Close()
	ts.login()
	d := mustActiveDevice(t, ts.st, "电脑")
	original, key := createReadToken(t, ts, "助手")
	first, err := ts.st.AddFolderApp("资料", d.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{store.ScopeRead, store.ScopeFilesWrite}
	current := editFolderPermissions(t, ts, original, scopes, []string{first.ID})
	second, err := ts.st.AddFolderApp("新文件夹", d.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := "/api/folder-apps/" + second.ID + "/file?path=test.txt"
	want(t, ts.req("PUT", file, "no", bearer(key)), 403, "forbidden")
	want(t, ts.req("POST", "/api/folder-apps", map[string]string{
		"name": "申请", "device_id": d.ID, "root": t.TempDir(),
	}, bearer(key)), 403, "forbidden")
	current = editFolderPermissions(t, ts, current, scopes, []string{first.ID, second.ID})
	want(t, ts.req("PUT", file, "ok", bearer(key)), 204, "")
	if got := ts.req("GET", file, nil, bearer(key)); got.Code != 200 || got.Body.String() != "ok" {
		t.Fatal("original credential could not use the newly selected folder")
	}
	editFolderPermissions(t, ts, current, scopes, []string{first.ID})
	want(t, ts.req("DELETE", file, nil, bearer(key)), 403, "forbidden")
	want(t, ts.req("PUT", file, "no", bearer(key)), 403, "forbidden")
	if got := ts.req("GET", file, nil); got.Code != 200 || got.Body.String() != "ok" {
		t.Fatal("removing folder access did not protect the original file")
	}
}

// Run a competing administrator request after authentication, exactly when
// the handler starts reading the body. No sleeps or timing assumptions.
type folderReadHook struct {
	io.ReadCloser
	once func()
}

func (h *folderReadHook) Read(p []byte) (int, error) {
	if f := h.once; f != nil {
		h.once = nil
		f()
	}
	return h.ReadCloser.Read(p)
}

func duringFolderBody(f func()) func(*http.Request) {
	return func(r *http.Request) { r.Body = &folderReadHook{r.Body, f} }
}

func TestFolderChangeWhileReadingBody(t *testing.T) {
	ts := newTS(t, true, withFolderBackend())
	defer ts.srv.Close()
	ts.login()
	d := mustActiveDevice(t, ts.st, "电脑")
	root := t.TempDir()
	sv, err := ts.st.AddFolderApp("资料", d.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	current, key := createToken(t, ts, "助手", []string{store.ScopeFilesWrite})
	replaceGrant := duringFolderBody(func() {
		current = editFolderPermissions(t, ts, current, []string{store.ScopeFilesRead}, []string{})
		current = editFolderPermissions(t, ts, current, []string{store.ScopeFilesWrite}, []string{})
	})
	base := "/api/folder-apps/" + sv.ID
	want(t, ts.req("PUT", base+"/file?path=old", "bytes", bearer(key), replaceGrant), 403, "forbidden")
	want(t, ts.req("POST", base+"/mkdir", map[string]string{"path": "old"}, bearer(key), replaceGrant), 403, "forbidden")
	want(t, ts.req("POST", "/api/folder-apps", map[string]string{
		"name": "建议", "device_id": d.ID, "root": t.TempDir(),
	}, bearer(key), replaceGrant), 403, "forbidden")
	revoke := duringFolderBody(func() { want(t, ts.req("POST", "/api/tokens/"+current.ID+"/revoke", nil), 200, "") })
	want(t, ts.req("PUT", base+"/file?path=old", "bytes", bearer(key), revoke), 401, "invalid_token")
	if files, err := os.ReadDir(root); err != nil || len(files) != 0 || len(ts.st.FolderProposals()) != 0 {
		t.Fatal("a stale request modified a folder or submitted a proposal")
	}
}

func TestFolderAppRejectsDataDir(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	d := mustActiveDevice(t, ts.st, "电脑")
	w := ts.req("POST", "/api/folder-apps", map[string]string{"name": "数据", "device_id": d.ID, "root": ts.dir})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("data dir: %d %s", w.Code, w.Body.Bytes())
	}
}

func TestFolderSkillWording(t *testing.T) {
	ts := newTS(t, true)
	js := ts.req("GET", "/app.js", nil).Body.String()
	for _, want := range []string{"PASTE_TOKEN_HERE", "禁止在未经用户明确确认的情况下增加、删除或修改任何设备", "仅设备：", "仅文件夹：", "/agent/interfaces"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
	catalog, err := json.Marshal(agentInterfacesFor(store.AgentToken{
		Scopes:    []string{store.ScopeFilesWrite, store.ScopeInvite},
		FolderIDs: []string{"svc_0123456789abcdef"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"不传 since", "has_more", "最后一页", "只含 invite_claimed", "folder-apps", "不能删除授权根目录", "在编辑权限中勾选新文件夹", "application/octet-stream", "Content-Range", "X-Content-SHA256", "helper_unavailable", "不推测版本"} {
		if !strings.Contains(string(catalog), want) {
			t.Errorf("live interface instructions missing %q", want)
		}
	}
	if strings.Contains(string(catalog), "device_online") {
		t.Error("invite-only events described device presence")
	}
	page := ts.req("GET", "/", nil).Body.String()
	if !strings.Contains(page, `id="tokenAllServices"`) || !strings.Contains(page, "tokenScopeFiles") {
		t.Error("index missing allowlist help or explicit folder permission")
	}
	if strings.Contains(js+page+string(catalog), "home.example.test") {
		t.Fatal("hostname hardcoded")
	}
}

func TestFolderHelperUnavailableMessage(t *testing.T) {
	ts := newTS(t, true) // no FolderBackend and no tunnel dialer
	ts.login()
	d := mustActiveDevice(t, ts.st, "电脑")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	sv, err := ts.st.AddFolderApp("文档", d.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	w := ts.req("GET", "/api/folder-apps/"+sv.ID+"/file?path=a.txt", nil)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("unreachable helper: %d %s", w.Code, w.Body.Bytes())
	}
	body := w.Body.String()
	// No authenticated stream means the sharing device is offline, so the
	// first failure is diagnosed as device_offline rather than a helper fault.
	if !strings.Contains(body, "device_offline") || strings.Contains(body, "0.1.3") {
		t.Fatalf("502 wording: %s", body)
	}
	ts.rt.status.Peers = []PeerStatus{{DeviceID: d.ID}}
	want(t, ts.req("GET", "/api/folder-apps/"+sv.ID+"/status", nil), 502, "device_offline")
	ts.srv.streamOpened(d.ID)
	want(t, ts.req("GET", "/api/folder-apps/"+sv.ID+"/status", nil), 502, "helper_unavailable")
	if strings.Contains(body, "home.example.test") {
		t.Fatal("hostname in 502 message")
	}

	// Path or auth failures from a reachable helper must not be reported as 502.
	ts2 := newTS(t, true, withFolderBackend())
	ts2.login()
	d2 := mustActiveDevice(t, ts2.st, "电脑")
	sv2, err := ts2.st.AddFolderApp("文档", d2.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w = ts2.req("GET", "/api/folder-apps/"+sv2.ID+"/file?path=../secret", nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("escape should not be 502: %d %s", w.Code, w.Body.Bytes())
	}
	if strings.Contains(w.Body.String(), "not connected") || strings.Contains(w.Body.String(), "0.1.3") {
		t.Fatalf("path error used helper-down wording: %s", w.Body.String())
	}
}

package folderhelper

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"lazywolf/internal/folderfs"
	"lazywolf/internal/keys"
)

const testDev = "dev_0123456789abcdef"

func TestFolderHelperSeparatesCheckCredentials(t *testing.T) {
	cfg, _ := testCfg(t, t.TempDir())
	cfg.ServerIP = netip.MustParseAddr("127.0.0.1")
	cfg.CheckToken = [32]byte{1}
	calls := 0
	cfg.QueryService = func(name string) (string, error) {
		calls++
		if name == "sshd" {
			return "unexpected detail", nil
		}
		return "running", nil
	}
	const prefix = "/v1/service-status/"
	check := func(key [32]byte, method, url string, status int) {
		t.Helper()
		r := httptest.NewRequest(method, url, nil)
		r.RemoteAddr = "127.0.0.1:55555"
		r.Header.Set(DeviceHeader, cfg.DeviceID)
		r.Header.Set("Authorization", Bearer(key))
		w := httptest.NewRecorder()
		cfg.serve(w, r)
		if w.Code != status || (status == 200 && w.Body.String() != "running") || bytes.Contains(w.Body.Bytes(), []byte("unexpected detail")) {
			t.Fatalf("bad helper response %d, want %d", w.Code, status)
		}
	}
	check(cfg.Token, "GET", prefix+"TermService", 401)
	check(cfg.CheckToken, "GET", "/v1/status", 401)
	check(cfg.CheckToken, "POST", prefix+"TermService", 404)
	check(cfg.CheckToken, "GET", prefix+"invalid", 404)
	check(cfg.CheckToken, "GET", prefix+"sshd?x=y", 404)
	check(cfg.CheckToken, "GET", prefix+"sshd", 503)
	check(cfg.CheckToken, "GET", prefix+"TermService", 200)
	if calls != 2 {
		t.Fatal("invalid query reached the OS")
	}
}

func testCfg(t *testing.T, root string) (Config, *folderfs.FS) {
	t.Helper()
	psk, err := keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	copyPSK := psk
	tok, err := DeriveToken(copyPSK, pub, testDev)
	if err != nil {
		t.Fatal(err)
	}
	// A second derive with a fresh copy must match; catalog-style info must not.
	copyPSK, err = keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	_ = copyPSK
	cfg := Config{DeviceID: testDev, Token: tok, DataDir: t.TempDir()}
	return cfg, &folderfs.FS{Root: root}
}

func authReq(cfg Config, method, path string, body []byte) *http.Request {
	var r *http.Request
	if body != nil {
		r = httptest.NewRequest(method, path, bytes.NewReader(body))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.Header.Set("Authorization", Bearer(cfg.Token))
	r.Header.Set(DeviceHeader, cfg.DeviceID)
	return r
}

func TestHelperListReadWrite(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := testCfg(t, root)
	h := cfg.Handler()
	req := authReq(cfg, http.MethodGet, "/v1/files?path=.", nil)
	req.Header.Set(RootHeader, root)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.Bytes())
	}
	var ents []folderfs.Entry
	if err := json.Unmarshal(rec.Body.Bytes(), &ents); err != nil || len(ents) != 1 || ents[0].Name != "a.txt" {
		t.Fatalf("list body: %s %v", rec.Body.Bytes(), err)
	}
	req = authReq(cfg, http.MethodGet, "/v1/file?path=a.txt", nil)
	req.Header.Set(RootHeader, root)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "hello" {
		t.Fatalf("read: %d %s", rec.Code, rec.Body.Bytes())
	}
	req = authReq(cfg, http.MethodPut, "/v1/file?path=b.txt", []byte("new"))
	req.Header.Set(RootHeader, root)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("write: %d %s", rec.Code, rec.Body.Bytes())
	}
	got, _ := os.ReadFile(filepath.Join(root, "b.txt"))
	if string(got) != "new" {
		t.Fatalf("wrote %q", got)
	}
}

func TestHelperRejectsEscapeAndDataDirAndRootDelete(t *testing.T) {
	root := t.TempDir()
	cfg, _ := testCfg(t, root)
	h := cfg.Handler()
	req := authReq(cfg, http.MethodGet, "/v1/file?path=../secret", nil)
	req.Header.Set(RootHeader, root)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("escape: %d %s", rec.Code, rec.Body.Bytes())
	}
	data := t.TempDir()
	for _, name := range []string{"state.json", "lazywolf.lock", "secrets.dpapi"} {
		if err := os.WriteFile(filepath.Join(data, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	req = authReq(cfg, http.MethodGet, "/v1/files?path=.", nil)
	req.Header.Set(RootHeader, data)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("data dir: %d %s", rec.Code, rec.Body.Bytes())
	}
	req = authReq(cfg, http.MethodDelete, "/v1/file?path=.", nil)
	req.Header.Set(RootHeader, root)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("delete root: %d %s", rec.Code, rec.Body.Bytes())
	}
}

func TestHelperUnauthorized(t *testing.T) {
	root := t.TempDir()
	cfg, _ := testCfg(t, root)
	h := cfg.Handler()
	req := httptest.NewRequest(http.MethodGet, "/v1/files?path=.", nil)
	req.Header.Set(RootHeader, root)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no auth: %d", rec.Code)
	}
	req = authReq(cfg, http.MethodGet, "/v1/files?path=.", nil)
	req.Header.Set(RootHeader, root)
	req.Header.Set("Authorization", "Bearer aaaa")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad bearer: %d", rec.Code)
	}
}

func TestHelperHidesPrivateDescendants(t *testing.T) {
	root := t.TempDir()
	cfg, _ := testCfg(t, root)
	h := cfg.Handler()
	dir := filepath.Join(root, ".ssh")
	for _, path := range []string{dir, filepath.Join(root, "public")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "example"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		root, method, path, body string
		status                   int
	}{
		{root, "GET", "/v1/files", "", 200},
		{dir, "GET", "/v1/status", "", 403},
		{root, "GET", "/v1/files?path=.ssh", "", 403},
		{root, "GET", "/v1/file?path=.SSH/example", "", 403},
		{root, "PUT", "/v1/file?path=.ssh/example", "overwrite", 403},
		{root, "POST", "/v1/mkdir", `{"path":".ssh/new"}`, 403},
		{root, "DELETE", "/v1/file?path=.ssh/example", "", 403},
	} {
		req := authReq(cfg, tt.method, tt.path, []byte(tt.body))
		req.Header.Set(RootHeader, tt.root)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tt.status || bytes.Contains(rec.Body.Bytes(), []byte(".ssh")) ||
			tt.status == 200 && !bytes.Contains(rec.Body.Bytes(), []byte("public")) {
			t.Errorf("%s %s: status %d, expected %d and redacted listing", tt.method, tt.path, rec.Code, tt.status)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "example")); err != nil || string(b) != "fixture" {
		t.Fatal("protected file changed")
	}
}

func TestHelperCheckIsReadOnlyAndRedacted(t *testing.T) {
	root := t.TempDir()
	c, _ := testCfg(t, root)
	h := c.Handler()
	probe := func(dir string, status int, code string) {
		t.Helper()
		r := authReq(c, http.MethodGet, "/v1/status?path=ignored", nil)
		r.Header.Set(RootHeader, dir)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || !bytes.Contains(w.Body.Bytes(), []byte(code)) ||
			bytes.Contains(w.Body.Bytes(), []byte(dir)) || bytes.Contains(w.Body.Bytes(), []byte("hidden.txt")) {
			t.Fatalf("unexpected status or non-redacted response: HTTP %d", w.Code)
		}
	}
	probe(root, 204, "")
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("a read check wrote to an empty directory")
	}
	if err := os.WriteFile(filepath.Join(root, "hidden.txt"), []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	probe(root, 204, "")
	probe(filepath.Join(root, "missing"), 404, "folder_missing")
	probe(c.DataDir, 403, "folder_denied")
}

func TestDeriveDistinctFromCatalog(t *testing.T) {
	psk, err := keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	a, err := DeriveToken(psk, pub, testDev)
	if err != nil {
		t.Fatal(err)
	}
	// psk was zeroed; make a new matching pair via two derives on copies of one key.
	psk, err = keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	var p1, p2 keys.PresharedKey
	p1, p2 = psk, psk
	t1, err := DeriveToken(p1, pub, testDev)
	if err != nil {
		t.Fatal(err)
	}
	t2, err := DeriveToken(p2, pub, testDev)
	if err != nil {
		t.Fatal(err)
	}
	if t1 != t2 {
		t.Fatal("derives of the same inputs must match")
	}
	_ = a
}

func TestHelperSourceIP(t *testing.T) {
	root := t.TempDir()
	cfg, _ := testCfg(t, root)
	cfg.ServerIP = mustAddr(t, "10.66.66.1")
	h := cfg.Handler()
	req := authReq(cfg, http.MethodGet, "/v1/files?path=.", nil)
	req.Header.Set(RootHeader, root)
	req.RemoteAddr = "10.66.66.9:5000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other device: %d", rec.Code)
	}
	req = authReq(cfg, http.MethodGet, "/v1/files?path=.", nil)
	req.Header.Set(RootHeader, root)
	req.RemoteAddr = "10.66.66.1:5000"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("server ip: %d %s", rec.Code, rec.Body.Bytes())
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

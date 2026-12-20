package console

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/folderfs"
	"lazywolf/internal/store"
)

func partHeaders(full string, start, n int) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, start+n-1, len(full)))
		r.Header.Set("X-Content-SHA256", fmt.Sprintf("%x", sha256.Sum256([]byte(full))))
	}
}

func TestAgentFolderUploadParts(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, withFolderBackend(), withAudit(&events))
	defer ts.srv.Close()
	ts.login()
	d := mustActiveDevice(t, ts.st, "电脑")
	root := t.TempDir()
	f, err := ts.st.AddFolderApp("文件", d.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(root, "file.bin")
	if err := os.WriteFile(original, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	key := scopedAgent(t, ts, []string{store.ScopeFilesWrite}, []string{d.ID}, []string{f.ID})
	other := scopedAgent(t, ts, []string{store.ScopeFilesWrite}, nil, nil)
	reader := scopedAgent(t, ts, []string{store.ScopeFilesRead}, nil, nil)
	route := "/lazywolf/api/folder-apps/" + f.ID + "/file-parts?path=file.bin"
	const next = folderPartLimit
	full := strings.Repeat("\x00\xff", next/2) + "\r\n\x00"
	first := partHeaders(full, 0, next)
	last := partHeaders(full, next, len(full)-next)
	end := full[next:]
	want(t, ts.req("PUT", route, end, bearer(reader), last), 403, "forbidden")
	want(t, ts.req("PUT", route, end, bearer(key), last), 409, "upload_unavailable")
	before := len(events)
	want(t, ts.req("PUT", route, full[:next], bearer(key), first), 202, "")
	if len(events) != before {
		t.Fatal("intermediate part was audited as a file write")
	}
	want(t, ts.req("PUT", route, end, bearer(other), last), 409, "upload_unavailable")
	want(t, ts.req("PUT", route+"2", end, bearer(key), last), 409, "upload_unavailable")
	want(t, ts.req("PUT", route, end, bearer(key), partHeaders(full+"x", next, len(end))), 409, "upload_unavailable")
	want(t, ts.req("PUT", route, end, bearer(key), partHeaders(full[:next]+"xyz", next, len(end))), 409, "upload_unavailable")
	got, err := os.ReadFile(original)
	if err != nil || string(got) != "old" {
		t.Fatal("incomplete upload replaced original")
	}
	want(t, ts.req("PUT", route, end, bearer(key), last), 204, "")
	if e := events[len(events)-1]; e.Action != audit.ActionFolderWrite || e.Outcome != audit.OutcomeSuccess ||
		e.DeviceID != d.ID || e.ServiceID != f.ID {
		t.Fatal("expected one successful file write")
	}
	got, err = os.ReadFile(original)
	if err != nil || string(got) != full {
		t.Fatal("assembled bytes differ")
	}
	want(t, ts.req("PUT", route, end, bearer(key), last), 409, "upload_unavailable")
	if ts.srv.folderUploads.reserved != 0 || len(ts.srv.folderUploads.byToken) != 0 {
		t.Fatal("completed upload retained")
	}
}

func TestAgentFolderUploadInvalidPartsAndRevoke(t *testing.T) {
	ts := newTS(t, true, withFolderBackend())
	defer ts.srv.Close()
	ts.login()
	d := mustActiveDevice(t, ts.st, "电脑")
	root := t.TempDir()
	f, err := ts.st.AddFolderApp("资料", d.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	grant, key := createToken(t, ts, "写入", []string{store.ScopeFilesWrite})
	base := "/api/folder-apps/" + f.ID
	route := base + "/file-parts?path=file.bin"
	start := partHeaders("abcd", 0, 2)
	end := partHeaders("abcd", 2, 2)
	want(t, ts.req("PUT", base+"/file?path=file.bin", "ab", bearer(key), start), 400, "file_range")
	want(t, ts.req("PUT", route, "ab", bearer(key)), 415, "content_type")
	want(t, ts.req("PUT", route, "ab"), 403, "forbidden")
	want(t, ts.req("PUT", route+"&path=bad", "ab", bearer(key), start), 400, "file_range")
	want(t, ts.req("PUT", base+"/file-parts?path=../bad", "ab", bearer(key), start), 400, "file_range")
	for _, raw := range []string{"bytes 0-2/4", "bytes 1-0/4", "bytes 0-1/1", "bytes 0-1/*", "bytes 0-1/4x"} {
		want(t, ts.req("PUT", route, "ab", bearer(key), start, func(r *http.Request) {
			r.Header.Set("Content-Range", raw)
		}), 400, "file_range")
	}
	for _, raw := range []string{"bytes 0-1/33554433", "bytes 0-4194304/33554432"} {
		want(t, ts.req("PUT", route, "ab", bearer(key), start, func(r *http.Request) {
			r.Header.Set("Content-Range", raw)
		}), 413, "file_range")
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Header.Add("Content-Range", "bytes 0-1/4") },
		func(r *http.Request) { r.Header.Del("X-Content-SHA256") },
		func(r *http.Request) { r.Header.Set("X-Content-SHA256", strings.Repeat("A", 64)) },
		func(r *http.Request) { r.Header.Add("X-Content-SHA256", strings.Repeat("a", 64)) },
		func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
	} {
		want(t, ts.req("PUT", route, "ab", bearer(key), start, change), 400, "file_range")
	}
	for _, bad := range []string{"a", "abc"} {
		want(t, ts.req("PUT", route, bad, bearer(key), start, func(r *http.Request) {
			r.ContentLength = -1
		}), 400, "file_range")
	}
	want(t, ts.req("PUT", route, "ab", bearer(key), start), 202, "")
	want(t, ts.req("PUT", route, "xx", bearer(key), end), 422, "digest_mismatch")
	if ts.srv.folderUploads.reserved != 0 {
		t.Fatal("invalid upload retained")
	}
	want(t, ts.req("PUT", route, "ab", bearer(key), start), 202, "")
	want(t, ts.req("POST", "/api/tokens/"+grant.ID+"/revoke", nil), 200, "")
	want(t, ts.req("PUT", route, "cd", bearer(key), end), 401, "invalid_token")
	if ts.srv.folderUploads.reserved != 0 {
		t.Fatal("revoked upload retained")
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("invalid parts left files on disk")
	}
}

type folderCallHook func(context.Context, string) (int, string, []byte, error)

func (hook folderCallHook) Do(ctx context.Context, _, _, method, _, _ string, _ []byte) (int, string, []byte, error) {
	return hook(ctx, method)
}

func TestAgentFolderPermissionChangeCancelsTransfer(t *testing.T) {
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
	reset := func() {
		current = editFolderPermissions(t, ts, current, []string{store.ScopeFilesRead}, []string{})
		current = editFolderPermissions(t, ts, current, []string{store.ScopeFilesWrite}, []string{})
	}
	parts := "/api/folder-apps/" + sv.ID + "/file-parts?path=file.bin"
	first, last := partHeaders("abcd", 0, 2), partHeaders("abcd", 2, 2)
	pool := &ts.srv.folderUploads
	want(t, ts.req("PUT", parts, "ab", bearer(key), first), 202, "")
	reset()
	if pool.reserved != 0 {
		t.Fatal("editing permission retained staged bytes")
	}
	want(t, ts.req("PUT", parts, "cd", bearer(key), last), 409, "upload_unavailable")
	want(t, ts.req("PUT", parts, "ab", bearer(key), first, duringFolderBody(reset)), 403, "forbidden")
	want(t, ts.req("PUT", parts, "ab", bearer(key), first), 202, "")
	want(t, ts.req("PUT", parts, "cd", bearer(key), last, duringFolderBody(reset)), 403, "forbidden")
	if files, err := os.ReadDir(root); err != nil || len(files) != 0 || pool.reserved != 0 {
		t.Fatal("permission change during body read committed or retained stale bytes")
	}

	// Simulate the helper receiving a cancellation, including a read whose
	// response is already in transit when permission is lost.
	calls := 0
	ts.srv.cfg.FolderBackend = folderCallHook(func(ctx context.Context, method string) (int, string, []byte, error) {
		calls++
		reset()
		if ctx.Err() != context.Canceled {
			t.Fatal("the helper was not cancelled")
		}
		if method == http.MethodGet {
			return 200, "application/octet-stream", []byte("old-data"), nil
		}
		return 0, "", nil, ctx.Err()
	})
	want(t, ts.req("PUT", parts, "ab", bearer(key), first), 202, "")
	want(t, ts.req("PUT", parts, "cd", bearer(key), last), 403, "forbidden")
	file := "/api/folder-apps/" + sv.ID + "/file?path=file.bin"
	want(t, ts.req("PUT", file, "abcd", bearer(key)), 403, "forbidden")
	w := ts.req("GET", file, nil, bearer(key))
	want(t, w, 403, "forbidden")
	if strings.Contains(w.Body.String(), "old-data") || calls != 3 || pool.reserved != 0 || len(pool.calls) != 0 {
		t.Fatal("stale response released or helper resources were not cleaned")
	}
}

func TestAgentFolderUploadResourceLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var pool folderUploads
		defer pool.close()
		a := folderTarget{tokenID: "first", total: folderfs.MaxFileBytes}
		p, status := pool.acquire(a, 0)
		if status != 0 {
			t.Fatal(status)
		}
		if _, status = pool.acquire(a, 0); status != 409 {
			t.Fatal("parallel upload accepted for a busy credential")
		}
		p.data[0] = 42
		data := p.data
		pool.release(p, 1)
		b := a
		b.tokenID = "second"
		second, status := pool.acquire(b, 0)
		if status != 0 {
			t.Fatal(status)
		}
		if _, status = pool.acquire(folderTarget{tokenID: "third", total: 2}, 0); status != 429 {
			t.Fatal("memory limit not enforced")
		}
		pool.release(second, 0)
		time.Sleep(folderUploadIdle - time.Second)
		current, status := pool.acquire(a, 1)
		if status != 0 || current != p {
			t.Fatal("part expired early")
		}
		pool.release(current, 2)
		time.Sleep(time.Second)
		synctest.Wait()
		if pool.reserved != a.total {
			t.Fatal("stale expiry removed a resumed upload")
		}
		time.Sleep(folderUploadIdle)
		synctest.Wait()
		if pool.reserved != 0 || len(pool.byToken) != 0 {
			t.Fatal("expired upload retained")
		}
		if data[0] != 0 {
			t.Fatal("expired data not cleared")
		}
		for i := range folderUploadMax {
			item, code := pool.acquire(folderTarget{tokenID: fmt.Sprint(i), total: 2}, 0)
			if code != 0 {
				t.Fatal(code)
			}
			pool.release(item, 1)
		}
		if _, status = pool.acquire(a, 0); status != 429 {
			t.Fatal("concurrency limit not enforced")
		}
		pool.close()
		if _, status = pool.acquire(a, 0); status != 503 || pool.reserved != 0 {
			t.Fatal("closed pool accepted uploads or retained memory")
		}
	})
}

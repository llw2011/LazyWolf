package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"lazywolf/internal/audit"
	"lazywolf/internal/ota"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

func testUpdates(t *testing.T) (*tsrv, string, string, ed25519.PrivateKey) {
	t.Helper()
	ts, d, token := catalogFixture(t)
	ts.login()
	ts.srv.cfg.UpdateDir = filepath.Join(ts.dir, "updates")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ts.srv.updates.inspect = func(f *os.File, product string) (ota.Signed, int64, error) {
		return ota.InspectWithKey(f, product, pub)
	}
	t.Cleanup(ts.srv.Close)
	return ts, d.ID, token, key
}

func updateBundle(t *testing.T, key ed25519.PrivateKey, product string, version string, rollback bool, payload string) ([]byte, ota.Signed) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "payload-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(payload); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	signed, err := ota.Pack(&out, f, ota.Manifest{Product: product, Version: version, Code: ota.WindowsCode(version), Rollback: rollback}, key)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), signed
}

func putChunk(ts *tsrv, product, id string, start, total int, b []byte, mods ...func(*http.Request)) *httptest.ResponseRecorder {
	upload := func(r *http.Request) {
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, start+len(b)-1, total))
		if id != "" {
			r.Header.Set(uploadIDHeader, id)
		}
	}
	return ts.req("PUT", "/lazywolf/api/updates/"+product, string(b), append([]func(*http.Request){upload}, mods...)...)
}

func publishedDeviceReq(ts *tsrv, id, token, path string, mods ...func(*http.Request)) *httptest.ResponseRecorder {
	pathMod := func(r *http.Request) { r.URL.Path = path }
	return catalogReq(ts, id, token, append([]func(*http.Request){pathMod}, mods...)...)
}

func TestUpdateCandidateAndPublishedAreSeparate(t *testing.T) {
	ts, device, token, key := testUpdates(t)
	var events []audit.AuditEvent
	withAudit(&events)(&ts.srv.cfg)
	const devicePath = "/lazywolf/api/device/updates/" + ota.Windows
	const publish = "/lazywolf/api/updates/" + ota.Windows + "/publish"
	payload := "synthetic windows payload"
	pack, signed := updateBundle(t, key, ota.Windows, "0.1.23", false, payload)
	download := devicePath + "/" + signed.Manifest.SHA256
	w := putChunk(ts, ota.Windows, "", 0, len(pack), pack[:13])
	want(t, w, 202, "")
	var ack = body[struct {
		UploadID    string `json:"upload_id"`
		Next, Total int
	}](t, w)
	if ack.UploadID == "" || ack.Next != 13 || ack.Total != len(pack) || len(events) != 0 {
		t.Fatal("invalid intermediate response or premature audit commit")
	}
	want(t, publishedDeviceReq(ts, device, token, devicePath), 204, "")
	w = putChunk(ts, ota.Windows, ack.UploadID, 13, len(pack), pack[13:])
	want(t, w, 200, "")
	candidate := body[updateView](t, w)
	if candidate.ID != releaseID(signed) || candidate.Candidate == nil || *candidate.Candidate != signed.Manifest {
		t.Fatal("wrong upload result")
	}
	if len(events) != 1 || events[0].Action != audit.ActionUpdateUpload || events[0].Outcome != audit.OutcomeSuccess {
		t.Fatal("missing successful upload audit")
	}
	want(t, publishedDeviceReq(ts, device, token, devicePath), 204, "")
	want(t, publishedDeviceReq(ts, device, token, download), 404, "not_found")
	w = ts.req("GET", adminUpdatesPath, nil)
	want(t, w, 200, "")
	views := body[[]updateView](t, w)
	if len(views) != 2 || views[0].ID != candidate.ID || views[0].Current != nil || views[1].Product != ota.Android || views[1].Candidate != nil {
		t.Fatal("wrong platform state")
	}
	req := map[string]string{"id": candidate.ID}
	want(t, ts.req("POST", publish, req, noHeader(CSRFHeader)), 403, "csrf")
	want(t, ts.req("POST", publish, req), 200, "")
	if len(events) != 3 || events[1].Outcome != audit.OutcomeDenied || events[2].Action != audit.ActionUpdatePublish || events[2].Outcome != audit.OutcomeSuccess {
		t.Fatal("missing denied or successful publication audit")
	}
	want(t, ts.req("POST", publish, req), 409, "update_obsolete")
	if err := os.Remove(filepath.Join(ts.srv.cfg.UpdateDir, ota.Windows+".lwupdate")); err != nil {
		t.Fatal(err)
	}
	// Discard memory state to exercise the durable marker and snapshot.
	ts.srv.updates.heads = make(map[string]updateHead)
	w = publishedDeviceReq(ts, device, token, deviceUpdatesPath+ota.Windows)
	want(t, w, 200, "")
	if got := body[ota.Signed](t, w); got != signed {
		t.Fatal("wrong published manifest")
	}
	w = publishedDeviceReq(ts, device, token, download)
	want(t, w, 200, "")
	if w.Body.String() != payload || w.Header().Get("Content-Length") != strconv.Itoa(len(payload)) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("payload includes a header, was truncated, or allows caching")
	}
	want(t, publishedDeviceReq(ts, device, token, deviceUpdatesPath+ota.Android), 204, "")
	if err := ts.st.RevokeDevice(device); err != nil {
		t.Fatal(err)
	}
	want(t, publishedDeviceReq(ts, device, token, download), 401, "device_unauthorized")
	want(t, publishedDeviceReq(ts, device, token, devicePath), 401, "device_unauthorized")
	if strings.Contains(ts.logs.String(), token) || strings.Contains(ts.logs.String(), ack.UploadID) {
		t.Fatal("credentials leaked to logs")
	}
}

func TestUpdateLocalImportStaleReviewDowngradeAndRecovery(t *testing.T) {
	ts, id, token, key := testUpdates(t)
	const api = adminUpdatesPath + "/" + ota.Android + "/publish"
	const devicePath = deviceUpdatesPath + ota.Android
	want(t, ts.req("GET", adminUpdatesPath, nil), 200, "")
	local := filepath.Join(ts.srv.cfg.UpdateDir, ota.Android+".lwupdate")
	importPackage := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(local, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(s ota.Signed) *httptest.ResponseRecorder {
		return ts.req("POST", api, map[string]string{"id": releaseID(s)})
	}
	v1, s1 := updateBundle(t, key, ota.Android, "0.1.23", false, "initial")
	v2, s2 := updateBundle(t, key, ota.Android, "0.1.24", true, "recovery")
	importPackage(v1)
	want(t, publish(s1), 200, "")
	for _, version := range []string{"0.1.23", "0.1.22"} {
		stale, s := updateBundle(t, key, ota.Android, version, true, "unapproved replacement")
		want(t, putChunk(ts, ota.Android, "", 0, len(stale), stale), 409, "update_obsolete")
		importPackage(stale)
		want(t, publish(s), 409, "update_obsolete")
	}
	importPackage(v2)
	want(t, publish(s1), 409, "update_changed")
	bad := bytes.Clone(v2)
	bad[len(bad)-1] ^= 1
	want(t, putChunk(ts, ota.Android, "", 0, len(bad), bad), 400, "update_invalid")
	if original, err := os.ReadFile(local); err != nil || !bytes.Equal(original, v2) {
		t.Fatal("failed upload damaged candidate")
	}
	importPackage(bad)
	want(t, publish(s2), 400, "update_invalid")
	got := body[ota.Signed](t, publishedDeviceReq(ts, id, token, devicePath))
	if got != s1 {
		t.Fatal("failed replacement changed the live package")
	}
	stop := func(s ota.Signed) *httptest.ResponseRecorder {
		return ts.req("POST", adminUpdatesPath+"/"+ota.Android+"/stop", map[string]string{"id": releaseID(s)})
	}
	want(t, stop(s2), 409, "update_changed")
	want(t, stop(s1), 204, "")
	ts.srv.updates.heads = make(map[string]updateHead)
	want(t, publishedDeviceReq(ts, id, token, devicePath), 204, "")
	want(t, publishedDeviceReq(ts, id, token, devicePath+"/"+s1.Manifest.SHA256), 404, "not_found")
	importPackage(v1)
	want(t, publish(s1), 409, "update_obsolete")
	views := body[[]updateView](t, ts.req("GET", adminUpdatesPath, nil))
	if !views[1].Stopped || views[1].CurrentID != releaseID(s1) || views[1].Candidate != nil {
		t.Fatal("missing withdrawal floor")
	}
	importPackage(v2)
	want(t, publish(s2), 200, "")
	want(t, stop(s1), 409, "update_changed")
	got = body[ota.Signed](t, publishedDeviceReq(ts, id, token, devicePath))
	if got != s2 || !got.Manifest.Rollback {
		t.Fatal("higher-code recovery package not published")
	}
	want(t, publishedDeviceReq(ts, id, token, devicePath+"/"+s1.Manifest.SHA256), 404, "not_found")
	live := filepath.Join(ts.srv.cfg.UpdateDir, ota.Android+"-"+releaseID(s2)+".published")
	if err := os.WriteFile(live, bad, 0600); err != nil {
		t.Fatal(err)
	}
	want(t, publishedDeviceReq(ts, id, token, devicePath+"/"+s2.Manifest.SHA256), 503, "update_unavailable")
	importPackage(v1)
	want(t, publish(s1), 503, "update_unavailable")
}

func TestUpdateUploadOffsetsOwnershipCancellationAndClose(t *testing.T) {
	ts, _, _, key := testUpdates(t)
	data, _ := updateBundle(t, key, ota.Windows, "0.1.26", false, "windows")
	want(t, putChunk(ts, ota.Android, "", 0, len(data), data), 400, "update_invalid")
	want(t, putChunk(ts, ota.Windows, "", 0, int(maxUpdateFile)+1, data), 400, "update_range")
	want(t, putChunk(ts, ota.Windows, "", 0, len(data), data, noHeader(CSRFHeader)), 403, "csrf")
	want(t, putChunk(ts, ota.Windows, "", 0, len(data), data, header("Content-Range", "bytes 0-12/100")), 400, "update_range")
	start := func(product string) string {
		w := putChunk(ts, product, "", 0, len(data), data[:10])
		want(t, w, 202, "")
		return body[struct {
			ID string `json:"upload_id"`
		}](t, w).ID
	}
	assertRemoved := func() {
		t.Helper()
		if _, err := os.Stat(filepath.Join(ts.srv.cfg.UpdateDir, ota.Windows+".partial")); !os.IsNotExist(err) {
			t.Fatal("partial upload left behind")
		}
	}
	id := start(ota.Windows)
	replacement := start(ota.Windows)
	if id == replacement {
		t.Fatal("upload id reused")
	}
	want(t, putChunk(ts, ota.Windows, id, 10, len(data), data[10:]), 409, "update_changed")
	initialCookie := ts.cookie
	ts.cookie = ""
	ts.login()
	want(t, putChunk(ts, ota.Windows, replacement, 10, len(data), data[10:]), 409, "update_changed")
	ts.cookie = initialCookie
	want(t, putChunk(ts, ota.Windows, replacement, 11, len(data), data[11:]), 409, "update_changed")
	assertRemoved()
	id = start(ota.Windows)
	want(t, ts.req("DELETE", adminUpdatesPath+"/"+ota.Windows, nil, header(uploadIDHeader, id)), 204, "")
	assertRemoved()
	start(ota.Windows)
	start(ota.Android)
	ts.srv.Close()
	assertRemoved()
	if files, err := os.ReadDir(ts.srv.cfg.UpdateDir); err != nil || len(files) != 0 {
		t.Fatal("unexpected staged files")
	}
}

func TestUpdatePathsSessionsAndTransport(t *testing.T) {
	ts, device, token, _ := testUpdates(t)
	const path = deviceUpdatesPath + ota.Windows
	want(t, publishedDeviceReq(ts, device, token, path, func(r *http.Request) { r.TLS = nil }), 403, "insecure_transport")
	want(t, publishedDeviceReq(ts, device, token, path, func(r *http.Request) { r.Method = "POST" }), 405, "method")
	want(t, publishedDeviceReq(ts, device, token, path, func(r *http.Request) { r.URL.RawQuery = "file=x" }), 400, "invalid_request")
	want(t, publishedDeviceReq(ts, device, token, path, func(r *http.Request) { r.Header.Add("Authorization", "Bearer extra") }), 401, "device_unauthorized")
	for _, bad := range []string{"", "unknown", "../updates", ota.Android + "/", ota.Windows + "/not-a-digest", ota.Windows + "/../../file"} {
		want(t, publishedDeviceReq(ts, device, token, deviceUpdatesPath+bad), 400, "invalid_request")
	}
	_, agent := createToken(t, ts, "control", []string{store.ScopeControl})
	want(t, ts.req("GET", adminUpdatesPath, nil, bearer(agent)), 403, "forbidden")
	want(t, ts.req("POST", adminUpdatesPath+"/"+ota.Windows+"/publish", map[string]any{}, bearer(agent)), 403, "forbidden")
	want(t, ts.req("GET", "/updates/"+ota.Windows+".lwupdate", nil), 404, "")
	want(t, ts.req("GET", path, nil, header("X-Forwarded-Proto", "https")), 401, "device_unauthorized")
	ts.cookie = ""
	want(t, ts.req("GET", adminUpdatesPath, nil), 401, "unauthenticated")
	want(t, putChunk(ts, ota.Windows, "", 0, 1, []byte("x")), 401, "unauthenticated")
}

// Exercise release downloads only on a private loopback TLS listener. Keep
// fixtures read-only and stage only signed bundles inside the disposable store.
func TestPublishedReleaseFixtures(t *testing.T) {
	run := flag.Lookup("test.run")
	if os.Getenv("LAZYWOLF_OTA_FIXTURES") != "1" || run == nil || run.Value.String() == "" {
		t.Skip("requires a focused, explicitly enabled release test")
	}
	ts, d, token := catalogFixture(t)
	ts.login()
	t.Cleanup(ts.srv.Close)
	ts.srv.cfg.UpdateDir = filepath.Join(ts.dir, "updates")
	tlsServer := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[tlsServer.Listener.Addr().String()] = true
	tlsServer.StartTLS()
	defer tlsServer.Close()
	psk, err := ts.st.DevicePSK(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	src, err := ota.NewSource(tlsServer.URL, "/lazywolf", d.ID, tlspin.Of(tlsServer.Certificate()).String(), ts.st.ServerPublicKey(), psk)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Clear()
	ctx := context.Background()
	for product, parent := range map[string]string{ota.Windows: "desktop", ota.Android: "android"} {
		t.Run(product, func(t *testing.T) {
			matches, err := filepath.Glob(filepath.Join("..", "..", "artifacts", "releases", parent, "*", "*.lwupdate"))
			if err != nil || len(matches) != 1 {
				t.Fatalf("want exactly one signed %s package, found %d", parent, len(matches))
			}
			f, err := os.Open(matches[0])
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			signed, off, err := ota.Inspect(f, product)
			if err != nil {
				t.Fatal(err)
			}
			total := int(off + signed.Manifest.Size)
			chunk := make([]byte, updateChunkSize)
			var uploadID string
			for start := 0; start < total; start += len(chunk) {
				data := chunk[:min(len(chunk), total-start)]
				if _, err := f.ReadAt(data, int64(start)); err != nil {
					t.Fatal(err)
				}
				w := putChunk(ts, product, uploadID, start, total, data)
				if start+len(data) == total {
					want(t, w, 200, "")
					if body[updateView](t, w).ID != releaseID(signed) {
						t.Fatal("unexpected candidate")
					}
				} else {
					want(t, w, 202, "")
					uploadID = body[struct {
						ID string `json:"upload_id"`
					}](t, w).ID
					if uploadID == "" {
						t.Fatal("missing upload receipt")
					}
				}
			}
			devicePath := "/lazywolf" + deviceUpdatesPath + product
			want(t, publishedDeviceReq(ts, d.ID, token, devicePath), 204, "")
			want(t, ts.req("POST", "/lazywolf/api/updates/"+product+"/publish", map[string]string{"id": releaseID(signed)}), 200, "")
			if body[ota.Signed](t, publishedDeviceReq(ts, d.ID, token, devicePath)) != signed {
				t.Fatal("published manifest changed")
			}
			w := publishedDeviceReq(ts, d.ID, token, devicePath+"/"+signed.Manifest.SHA256)
			if w.Code != 200 || int64(w.Body.Len()) != signed.Manifest.Size ||
				w.Header().Get("Content-Length") != strconv.FormatInt(signed.Manifest.Size, 10) ||
				fmt.Sprintf("%x", sha256.Sum256(w.Body.Bytes())) != signed.Manifest.SHA256 {
				t.Fatal("authorized payload differs from signed release")
			}
			offer, err := ota.Check(ctx, src, product)
			if err != nil || offer != signed {
				t.Fatalf("device check: %v", err)
			}
			last := int64(-1)
			ticks := 0
			path, err := ota.Download(ctx, src, offer, t.TempDir(), func(received, total int64) {
				if received <= last || received > total || total != signed.Manifest.Size {
					t.Error("unexpected byte progress")
				}
				last = received
				ticks++
			})
			if err != nil || ticks < 3 || last != signed.Manifest.Size {
				t.Fatalf("device download: %v, %d ticks", err, ticks)
			}
			raw, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			if ota.VerifyFile(raw, signed, product) != nil {
				t.Fatal("download failed final file verification")
			}
			// Modify only the disposable download, never a publisher's release.
			at := signed.Manifest.Size / 2
			var octet [1]byte
			if _, err := raw.ReadAt(octet[:], at); err != nil {
				t.Fatal(err)
			}
			octet[0] ^= 1
			if _, err := raw.WriteAt(octet[:], at); err != nil {
				t.Fatal(err)
			}
			if err := ota.VerifyFile(raw, signed, product); !errors.Is(err, ota.ErrInvalid) {
				t.Fatalf("tampered payload accepted: %v", err)
			}
			t.Logf("%s %s verified, %d bytes in %d progress events, modified payload rejected", product, signed.Manifest.Version, last, ticks)
			want(t, ts.req("POST", "/lazywolf/api/updates/"+product+"/stop", map[string]string{"id": releaseID(signed)}), 204, "")
			if _, err = ota.Check(ctx, src, product); !errors.Is(err, ota.ErrNoUpdate) {
				t.Fatalf("offer not withdrawn: %v", err)
			}
			if _, err = ota.Download(ctx, src, offer, t.TempDir(), nil); err == nil {
				t.Fatal("withdrawn payload downloaded")
			}
		})
	}
}

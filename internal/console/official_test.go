package console

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"lazywolf/internal/ota"
)

func feedReply(data []byte) *http.Response {
	status := http.StatusOK
	if data == nil {
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, ContentLength: int64(len(data)), Body: io.NopCloser(bytes.NewReader(data))}
}

func TestOfficialChecksOnlyOnExplicitActionAcrossRestart(t *testing.T) {
	ts, _, _, _ := testUpdates(t)
	synctest.Test(t, func(t *testing.T) {
		var hits atomic.Int32
		start := func() *officialSync {
			o := newOfficialSync(ts.srv)
			o.client = &http.Client{Transport: networkTransport(func(*http.Request) (*http.Response, error) {
				hits.Add(1)
				return feedReply(nil), nil
			})}
			o.restore()
			t.Cleanup(o.close)
			return o
		}
		if err := os.WriteFile(filepath.Join(ts.dir, "official-updates.url"), []byte(networkFeedURL+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		o := start()
		if state := o.snapshot(); state.Enabled || state.Source != networkFeedURL {
			t.Fatal("prefill must not be consent")
		}
		time.Sleep(48 * time.Hour)
		if hits.Load() != 0 {
			t.Fatal("prefill contacted publisher")
		}
		if _, err := o.apply("enable", networkFeedURL); err != "" {
			t.Fatal("failed to opt in")
		}
		synctest.Wait()
		if hits.Load() != 2 || o.snapshot().Results[ota.Windows] != "missing" {
			t.Fatal("initial check missing")
		}
		o.close()
		// A restart with consent enabled must not start a periodic check.
		ts.clk.add(23 * time.Hour)
		o = start()
		time.Sleep(48 * time.Hour)
		if hits.Load() != 2 {
			t.Fatal("restart scheduled an automatic check")
		}
		if _, err := o.apply("check", ""); err != "" {
			t.Fatal("explicit check failed")
		}
		synctest.Wait()
		if hits.Load() != 4 {
			t.Fatal("explicit check skipped")
		}
		if _, err := o.apply("disable", ""); err != "" {
			t.Fatal("disable failed")
		}
		o.close()
		o = start()
		time.Sleep(48 * time.Hour)
		if o.snapshot().Enabled || hits.Load() != 4 {
			t.Fatal("disabled consent lost after restart")
		}
	})
}

func TestOfficialSettingsAuthorizationAndCorruptPreference(t *testing.T) {
	ts, _, _, _ := testUpdates(t)
	ts.srv.official.client = &http.Client{Transport: networkTransport(func(*http.Request) (*http.Response, error) {
		t.Error("unauthorized check requested")
		return feedReply(nil), nil
	})}
	cmd := map[string]string{"action": "enable", "source": networkFeedURL}
	want(t, ts.req("POST", officialSyncPath, cmd, noHeader(CSRFHeader)), 403, "csrf")
	want(t, ts.req("POST", officialSyncPath, cmd, header("Origin", "https://elsewhere.example")), 403, "csrf")
	want(t, ts.req("POST", officialSyncPath, cmd, noHeader("Cookie")), 401, "unauthenticated")
	want(t, ts.req("HEAD", officialSyncPath, cmd, header("Content-Type", "application/json")), 200, "")
	if ts.srv.official.snapshot().Enabled {
		t.Fatal("HEAD changed automatic update settings")
	}
	want(t, ts.req("GET", officialEventsPath, nil, header("Sec-Fetch-Site", "cross-site")), 403, "forbidden")
	want(t, ts.req("GET", officialSyncPath, nil, header("X-Forwarded-For", "192.0.2.1")), 403, "insecure_transport")
	want(t, ts.req("POST", officialSyncPath, map[string]string{"action": "check"}), 409, "update_sync_disabled")
	want(t, ts.req("POST", officialSyncPath, map[string]string{"action": "enable", "source": "http://127.0.0.1/"}), 400, "update_source_invalid")
	want(t, ts.req("POST", officialSyncPath, map[string]string{"action": "publish", "product": ota.Android}), 400, "bad_request")
	want(t, ts.req("GET", adminUpdatesPath, nil), 200, "")
	pref := filepath.Join(ts.srv.cfg.UpdateDir, officialPrefsFile)
	partial := filepath.Join(ts.srv.cfg.UpdateDir, ota.Windows+".fetching")
	for path, content := range map[string]string{pref: `{"enabled":true,"source":"https://updates.example.com/client/","enabled":true}`, partial: "unfinished"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	o := newOfficialSync(ts.srv)
	defer o.close()
	var hits atomic.Int32
	o.client = &http.Client{Transport: networkTransport(func(*http.Request) (*http.Response, error) { hits.Add(1); return feedReply(nil), nil })}
	o.restore()
	if o.snapshot().Enabled || hits.Load() != 0 {
		t.Fatal("corrupt preference opted in")
	}
	if _, err := os.Stat(partial); !os.IsNotExist(err) {
		t.Fatal("orphaned download survived")
	}
}

// The browser sees a real byte count while a response is blocked. An
// accepted manual upload must still win, even when the response finishes.
func TestOfficialProgressCancelAndManualPriority(t *testing.T) {
	for _, mode := range []string{"disable", "close", "upload"} {
		t.Run(mode, func(t *testing.T) {
			ts, _, _, key := testUpdates(t)
			o := ts.srv.official
			o.key = key.Public().(ed25519.PublicKey)
			data, _ := updateBundle(t, key, ota.Windows, "1.0.2", false, strings.Repeat("x", 512<<10))
			manual, old := updateBundle(t, key, ota.Windows, "1.0.1", false, "offline")
			blocked, release := make(chan struct{}), make(chan struct{})
			var hits atomic.Int32
			o.client = &http.Client{Transport: networkTransport(func(r *http.Request) (*http.Response, error) {
				if hits.Add(1) > 1 {
					return feedReply(nil), nil
				}
				pr, pw := io.Pipe()
				go func() {
					defer pw.Close()
					if _, err := pw.Write(data[:len(data)/2]); err != nil {
						return
					}
					close(blocked)
					select {
					case <-r.Context().Done():
					case <-release:
						_, _ = pw.Write(data[len(data)/2:])
					}
				}()
				return &http.Response{StatusCode: 200, ContentLength: int64(len(data)), Body: pr}, nil
			})}
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			want(t, ts.req("POST", networkSyncAPI, map[string]string{"action": "enable", "source": networkFeedURL}), 200, "")
			select {
			case <-blocked:
			case <-ctx.Done():
				t.Fatal("no progress")
			}
			want(t, ts.req("POST", officialSyncPath, map[string]string{"action": "check"}), 409, "update_sync_busy")
			h := httptest.NewUnstartedServer(ts.srv.Handler())
			ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), false)] = true
			h.Start()
			defer h.Close()
			r, err := http.NewRequestWithContext(ctx, "GET", h.URL+"/lazywolf"+officialEventsPath, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.AddCookie(&http.Cookie{Name: SessionCookie, Value: ts.cookie})
			resp, err := h.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("stream status %d", resp.StatusCode)
			}
			reader := bufio.NewReader(resp.Body)
			var v officialView
			for v.Received < int64(len(data)/2) {
				event, raw := readWarningEvent(t, reader)
				if event != "sync" || json.Unmarshal([]byte(raw), &v) != nil || !v.Running || v.Total != int64(len(data)) || v.Product != ota.Windows {
					t.Fatal("wrong progress snapshot")
				}
			}
			if v.Received != int64(len(data)/2) {
				t.Fatal("progress exceeded delivered bytes")
			}
			switch mode {
			case "disable":
				want(t, ts.req("POST", networkSyncAPI, map[string]string{"action": "disable"}), 200, "")
			case "close":
				ts.srv.Close()
			case "upload":
				want(t, putChunk(ts, ota.Windows, "", 0, len(manual), manual), 200, "")
				close(release)
			}
			if err := o.waitIdle(ctx); err != nil {
				t.Fatal(err)
			}
			if mode == "upload" {
				list := body[[]updateView](t, ts.req("GET", adminUpdatesPath, nil))
				if list[0].ID != releaseID(old) || o.snapshot().Results[ota.Windows] != "conflict" {
					t.Fatal("manual candidate replaced")
				}
			} else if hits.Load() != 1 {
				t.Fatal("canceled check continued")
			}
			for _, suffix := range []string{".fetching", ".official", ".current"} {
				if _, err := os.Stat(filepath.Join(ts.srv.cfg.UpdateDir, ota.Windows+suffix)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("left unwanted update file", suffix)
				}
			}
		})
	}
}

func TestOfficialStaleApprovalAndDamagedReplacement(t *testing.T) {
	ts, _, _, key := testUpdates(t)
	o := ts.srv.official
	o.key = key.Public().(ed25519.PublicKey)
	first, a := updateBundle(t, key, ota.Windows, "1.1.1", false, "first")
	second, b := updateBundle(t, key, ota.Windows, "1.1.2", false, "second")
	data := first
	o.client = &http.Client{Transport: networkTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, ota.Windows+".lwupdate") {
			return feedReply(data), nil
		}
		return feedReply(nil), nil
	})}
	h := networkHome{tsrv: ts}
	h.sync(t, "enable")
	data = bytes.Clone(second)
	data[len(data)-1] ^= 1
	h.sync(t, "check")
	if o.snapshot().Results[ota.Windows] != "invalid" {
		t.Fatal("damaged payload accepted")
	}
	wantID := func(want string) {
		t.Helper()
		items := body[[]updateView](t, ts.req("GET", adminUpdatesPath, nil))
		if items[0].ID != want || items[0].Current != nil {
			t.Fatal("unexpected approval")
		}
	}
	wantID(releaseID(a))
	data = second
	h.sync(t, "check")
	wantID(releaseID(b))
	want(t, ts.req("POST", adminUpdatesPath+"/"+ota.Windows+"/publish", map[string]string{"id": releaseID(a)}), 409, "update_changed")
	wantID(releaseID(b))
}

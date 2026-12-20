//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/ota"
	"lazywolf/internal/paths"
)

// No socket, ADB, web browser, user profile or release artifact is required.
func TestPhoneFixture(t *testing.T) {
	// Build the lab's directory layout inside the test workspace. A clean
	// source checkout has neither a release directory nor a local .gotmp.
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".gotmp"), 0700); err != nil {
		t.Fatal("cannot create fixture workspace")
	}
	f, err := newFixture(repo, "127.0.0.1:17861")
	if err != nil {
		t.Fatal("isolated origin initialization failed")
	}
	defer func() {
		if f.close() != nil {
			t.Error("cleanup failed")
		}
		if _, err := os.Lstat(f.root); !errors.Is(err, os.ErrNotExist) {
			t.Error("scratch data remained")
		}
	}()
	for _, name := range []string{"", claim, marker} {
		if ok, _, err := paths.CheckRestricted(filepath.Join(f.root, name)); err != nil || !ok {
			t.Fatal("unexpected fixture permissions")
		}
	}
	read := func() string {
		data, err := os.ReadFile(filepath.Join(f.root, claim))
		defer clear(data)
		if err != nil {
			t.Fatal("invite unavailable")
		}
		info, err := claimuri.Parse(string(data))
		if err != nil || info.SPKI != f.cert.Pin.String() || info.Host() != f.addr {
			t.Fatal("invite not bound to this TLS certificate")
		}
		return strings.TrimPrefix(info.URL, "https://"+f.addr)
	}
	old := read()
	if f.invite() != nil {
		t.Fatal("could not rotate invite")
	}
	link := read()
	if link == old {
		t.Fatal("invite reused")
	}
	req := func(method, path string, body string, token string, code int) {
		t.Helper()
		r := httptest.NewRequest(method, "https://"+f.addr+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1"
		if method == "POST" {
			r.Header.Set("Accept", "application/json")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if token != "" {
			r.Header.Set(devicecatalog.DeviceHeader, f.id)
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		defer clear(w.Body.Bytes())
		if w.Code != code {
			t.Fatalf("unexpected HTTP result: got %d, want %d", w.Code, code)
		}
	}
	req("GET", "/api/updates", "", "", 404)
	req("POST", "/api/updates/"+ota.Android+"/publish", "", "", 404)
	req("GET", "/api/device/updates/"+ota.Windows, "", "", 404)
	req("GET", downloadPath, "", "", 401)
	req("GET", old, "", "", 404)
	req("GET", link, "", "", 200)
	key, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal("fixture key creation failed")
	}
	defer key.Zero()
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal("fixture public key unavailable")
	}
	body := url.Values{"confirm": {"1"}, "public_key": {pub.String()}}.Encode()
	req("POST", link, body, "", 200)
	req("POST", link, body, "", 404)
	if f.invite() == nil || len(f.st.Grants()) != 0 || len(f.st.Services()) != 0 {
		t.Fatal("unexpected access")
	}
	if _, err := os.Stat(filepath.Join(f.root, claim)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("consumed invite remained")
	}
	psk, err := f.st.DevicePSK(f.id)
	if err != nil {
		t.Fatal("temporary device missing")
	}
	defer psk.Zero()
	token, err := devicecatalog.DeriveToken(psk, f.st.ServerPublicKey(), f.id)
	if err != nil {
		t.Fatal("could not derive fixture device credential")
	}
	defer clear(token[:])
	req("GET", downloadPath, "", base64.RawURLEncoding.EncodeToString(token[:]), 204)
	t.Run("reject invalid and ambiguous bundles", func(t *testing.T) {
		local := &fixture{root: f.root, repo: f.root}
		dir := filepath.Join(f.root, "artifacts", "releases", "android", "fixture")
		if os.MkdirAll(dir, 0700) != nil {
			t.Fatal("fixture candidate dir")
		}
		path := filepath.Join(dir, ota.Android+".lwupdate")
		if os.WriteFile(path, []byte("unsigned"), 0600) != nil {
			t.Fatal("fixture candidate write")
		}
		if got, err := currentRelease(f.root); err != nil || got != path {
			t.Fatal("candidate path mismatch")
		}
		if local.publish() == nil {
			t.Fatal("accepted unsigned candidate")
		}
		if os.WriteFile(filepath.Join(dir, "other.lwupdate"), []byte("extra"), 0600) != nil {
			t.Fatal("fixture second candidate")
		}
		if _, err := currentRelease(f.root); err == nil {
			t.Fatal("selected from ambiguous candidates")
		}
	})
}

func TestPacingCountsOnlyActualBodyWrites(t *testing.T) {
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", "1048576")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writer := &pacedWriter{ResponseWriter: w, ctx: ctx, written: new(atomic.Int64)}
	writer.WriteHeader(http.StatusOK)
	writer.start = time.Now().Add(-time.Second)
	block := bytes.Repeat([]byte{1}, 4096)
	if n, err := writer.Write(block); err != nil || n != len(block) || !bytes.Equal(w.Body.Bytes(), block) {
		t.Fatal("payload altered")
	}
	cancel()
	writer.start = time.Now()
	if n, err := writer.Write(make([]byte, 512<<10)); !errors.Is(err, context.Canceled) || n != 0 || writer.written.Load() != int64(len(block)) {
		t.Fatal("cancelled bytes counted")
	}
}

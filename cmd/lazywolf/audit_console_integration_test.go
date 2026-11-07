package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/audit"
	"lazywolf/internal/auth"
	"lazywolf/internal/console"
	"lazywolf/internal/lock"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
)

// Exercises the real console and durable sink together without a listener,
// devices, production state or network configuration.
func TestConsoleAuditDurabilityAndSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := paths.Restrict(dir); err != nil {
		t.Fatal(err)
	}
	lk, err := lock.Acquire(lock.Path(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const password = "temporary audit integration secret"
	hash, err := auth.Hash([]byte(password), cheap)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAdminPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	w, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := newAuditRuntime(w)
	defer a.close()
	srv, err := console.New(console.Config{Store: st, Hosts: []string{"127.0.0.1:7660"}, Logf: func(string, ...any) {}, Audit: a.emit})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	var session *http.Cookie
	request := func(method, path string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&body).Encode(payload); err != nil {
				t.Fatal(err)
			}
		}
		r := httptest.NewRequest(method, "http://127.0.0.1:7660"+path, &body)
		r.RemoteAddr = "127.0.0.1:45000"
		if method != http.MethodGet && method != http.MethodHead {
			r.Header.Set(console.CSRFHeader, "1")
			r.Header.Set("Origin", "http://127.0.0.1:7660")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			if payload != nil {
				r.Header.Set("Content-Type", "application/json")
			}
		}
		if session != nil {
			r.AddCookie(session)
		}
		resp := httptest.NewRecorder()
		srv.Handler().ServeHTTP(resp, r)
		return resp
	}
	login := request(http.MethodPost, "/api/login", map[string]string{"password": password})
	if login.Code != http.StatusOK {
		t.Fatalf("login status %d: %s", login.Code, login.Body)
	}
	for _, c := range login.Result().Cookies() {
		if c.Name == console.SessionCookie {
			session = c
		}
	}
	if session == nil {
		t.Fatal("session cookie absent")
	}
	const deviceName = "temporary private device name"
	created := request(http.MethodPost, "/api/devices", map[string]string{"name": deviceName})
	if created.Code != http.StatusCreated {
		t.Fatalf("device status %d: %s", created.Code, created.Body)
	}
	var device struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &device); err != nil || device.ID == "" {
		t.Fatalf("missing device ID: %v", err)
	}
	revoked := request(http.MethodPost, "/api/devices/"+device.ID+"/revoke", nil)
	if revoked.Code != http.StatusOK {
		t.Fatalf("revoke status %d: %s", revoked.Code, revoked.Body)
	}
	const token = "sensitiveSyntheticClaimToken_0123456789ABCDE"
	failedClaim := request(http.MethodGet, "/claim/"+token, nil)
	if failedClaim.Code != http.StatusNotFound {
		t.Fatalf("claim status %d", failedClaim.Code)
	}
	srv.Close()
	a.close()
	if a.failed.Load() || a.dropped.Load() != 0 {
		t.Fatalf("audit failed=%v dropped=%d", a.failed.Load(), a.dropped.Load())
	}
	file, err := os.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	seen := map[string]bool{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		for _, secret := range []string{password, session.Value, token, deviceName} {
			if strings.Contains(line, secret) {
				t.Fatal("sensitive input leaked into audit file")
			}
		}
		var record struct {
			Event audit.AuditEvent `json:"event"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		e := record.Event
		if (e.Action == audit.ActionDeviceCreate || e.Action == audit.ActionDeviceRevoke) && e.DeviceID != device.ID {
			t.Fatalf("wrong device attribution for %s", e.Action)
		}
		seen[string(e.Action)+":"+string(e.Outcome)] = true
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"login:success", "device_create:success", "device_revoke:success", "access_denied:denied"} {
		if !seen[event] {
			t.Errorf("missing durable %s", event)
		}
	}
}

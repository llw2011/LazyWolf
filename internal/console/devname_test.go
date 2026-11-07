package console

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/claimuri"
)

func TestDeviceNameRejectsPastedClaim(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	w := ts.req("POST", "/api/devices", map[string]string{"name": "phone"})
	want(t, w, http.StatusCreated, "")
	d := body[deviceView](t, w)

	// Rejected names must never reach the store, its backups, the engine
	// sync hook, or the log. Compare bytes rather than scanning ciphertext.
	readFiles := func() map[string][]byte {
		t.Helper()
		entries, err := os.ReadDir(ts.dir)
		if err != nil {
			t.Fatal(err)
		}
		files := make(map[string][]byte, len(entries))
		for _, entry := range entries {
			data, err := os.ReadFile(filepath.Join(ts.dir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			files[entry.Name()] = data
		}
		return files
	}
	before := readFiles()
	beforeLog, beforeSyncs := ts.logs.String(), ts.syncCount()
	const token = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde"
	link := "https://wolf.test:7660/claim/" + token
	uri, err := claimuri.Build(link, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	inputs := []struct{ name, value string }{
		{"link", link},
		{"code", uri},
		{"uppercase-code", strings.ToUpper(uri)},
		{"path", "/claim/" + token},
		{"uppercase-path", "/CLAIM/" + token},
		{"escaped-path", "%2Fclaim%2F" + token},
		{"short-code", "LazyWolf:" + token},
		{"padded-code", " " + uri + " "},
	}
	for _, route := range []struct{ name, method, path string }{
		{"create", "POST", "/api/devices"},
		{"rename", "PATCH", "/api/devices/" + d.ID},
	} {
		for _, input := range inputs {
			t.Run(route.name+"/"+input.name, func(t *testing.T) {
				w := ts.req(route.method, route.path, map[string]string{"name": input.value})
				want(t, w, http.StatusBadRequest, "invalid")
				if got := body[apiError](t, w); got.Message != claimuri.NotA("a device name") {
					t.Fatal("claim-like name did not return the fixed, redacted error")
				}
				if strings.Contains(strings.ToLower(w.Body.String()), strings.ToLower(token)) {
					t.Fatal("claim token leaked into the response")
				}
				if ts.logs.String() != beforeLog || ts.syncCount() != beforeSyncs {
					t.Fatal("rejected name reached the log or engine sync hook")
				}
				devices := ts.st.Devices()
				if len(devices) != 1 || devices[0].ID != d.ID || devices[0].Name != "phone" {
					t.Fatal("rejected name changed devices in memory")
				}
				after := readFiles()
				if len(after) != len(before) {
					t.Fatal("rejected name changed store files")
				}
				for name, data := range before {
					if !bytes.Equal(after[name], data) {
						t.Fatalf("rejected name changed %s", name)
					}
				}
			})
		}
	}
}

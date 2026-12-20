package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	legal "lazywolf"
)

func TestModuleScope(t *testing.T) {
	for _, c := range []struct {
		path, version, scope string
		ok                   bool
	}{
		{"golang.org/x/crypto", "v0.55.0", "Android", true},
		{"golang.org/x/crypto", "v0.55.0", "Relay-Linux", true},
		{"golang.org/x/crypto", "v0.39.0", "Desktop", false},
		{"golang.org/x/tools", "v0.49.0", "Desktop", false},
		{"golang.org/x/tools", "v0.49.0", "", true},
		{"golang.org/x/tools", "v0.49.0", "Tool", false},
		{"unknown.example/new", "v0.0.1", "", false},
	} {
		if listed(c.path, c.version, c.scope) != c.ok {
			t.Errorf("unexpected notice coverage for %+v", c)
		}
	}
}

func TestOfflineTexts(t *testing.T) {
	var s strings.Builder
	if err := legal.WriteLicenses(&s); err != nil || s.String() != legal.License+"\n"+legal.ThirdPartyNotices {
		t.Fatal("offline output incomplete")
	}
}

func TestIncompleteAPK(t *testing.T) {
	name := filepath.Join(t.TempDir(), "incomplete.apk")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	if _, err := w.Create("assets/licenses/LICENSE"); err != nil {
		t.Fatal(err)
	}
	if w.Close() != nil || f.Close() != nil {
		t.Fatal("fixture write failed")
	}
	if err := checkArtifact(name); err == nil {
		t.Fatal("empty license allowed")
	}
}

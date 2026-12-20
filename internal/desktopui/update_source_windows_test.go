//go:build windows

package desktopui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/client"
	"lazywolf/internal/clientserviceid"
	"lazywolf/internal/desktop"
	"lazywolf/internal/ota"
)

func TestUpdateChannelManagedIdentity(t *testing.T) {
	dir := t.TempDir()
	id := clientserviceid.ID(dir, "home")
	if !matchesInstalledProfile(dir, "home", "", id) || !matchesInstalledProfile("", "", id, id) ||
		matchesInstalledProfile(dir, "other", "", id) || matchesInstalledProfile(dir, "home", "wrong", id) ||
		matchesInstalledProfile("", "", "", id) || matchesInstalledProfile(dir, "home", "", "") {
		t.Fatal("unverified background profile")
	}
}

func TestUpdateChannelPrecedence(t *testing.T) {
	for _, c := range []struct {
		joined, local bool
		want          updateChannel
	}{
		{true, true, fromEnrollment}, {true, false, fromEnrollment}, {false, true, fromLocalHome}, {false, false, fromOfficial},
	} {
		got := chooseChannel(c.joined, func() bool {
			if c.joined {
				t.Fatal("local host inspected for enrolled client")
			}
			return c.local
		})
		if got != c.want {
			t.Errorf("wrong channel %+v", c)
		}
		for _, err := range []error{ota.ErrNoUpdate, ota.ErrAuth, ota.ErrInvalid, ota.ErrUnavailable, errors.New("timeout")} {
			u := updateState{channel: got}
			u.offer(ota.Signed{}, err)
			if u.release.Signature != "" || u.channel != got || u.detail == "" || u.verifiedVersion != "" {
				t.Fatal("failed source allowed fallback")
			}
		}
	}
}

func TestUpdateChannelInvalidProfilesFailClosed(t *testing.T) {
	root := t.TempDir()
	if profilePresent(root) {
		t.Fatal("new desktop classified as enrolled")
	}
	if err := os.MkdirAll(filepath.Join(client.Root(root), "work"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(client.Root(root), "work", client.ProfileFile), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if !profilePresent(root) || standaloneChannel(t.Context(), root) != fromEnrollment {
		t.Fatal("invalid enrollment fell back")
	}
	for _, ch := range []updateChannel{fromOfficial, fromLocalHome} {
		u := updateState{channel: ch}
		if u.stillSelected(t.Context(), root, "", "", false) || u.stillSelected(t.Context(), root, "work", "", true) {
			t.Fatal("stale public or local offer accepted after enrollment")
		}
	}
	if result, ok := CheckRelease(t.Context(), root); ok || result != "enrolled unavailable" {
		t.Fatalf("unreadable enrollment was bypassed %q", result)
	}
	u := updateState{profile: updateEnrollment{dir: root, name: "work"}}
	if !u.stillSelected(t.Context(), root, "work", "", true) || u.stillSelected(t.Context(), root, "second", "", true) {
		t.Fatal("different enrollment after check")
	}
}

func TestUpdateChannelActions(t *testing.T) {
	a := application{page: "update"}
	if a.hasUpdateEnrollment() {
		t.Fatal("empty desktop is enrolled")
	}
	a.snapshot.Profiles = []desktop.ProfileSummary{{Name: "broken", Invalid: true}}
	if !a.hasUpdateEnrollment() {
		t.Fatal("invalid profile missing")
	}
	a.snapshot = desktop.Snapshot{}
	a.startup.attached = "test"
	if !a.hasUpdateEnrollment() {
		t.Fatal("background client must use original connection")
	}
	a.startup.attached = ""
	for _, ch := range []updateChannel{fromOfficial, fromLocalHome} {
		a.update = updateState{channel: ch}
		a.update.offer(ota.Signed{Manifest: ota.Manifest{Product: ota.Windows, Version: "1.2.3", Code: ota.WindowsCode("1.2.3"), Size: 1, SHA256: strings.Repeat("a", 64)}, Signature: "fixture"}, nil)
		if !strings.Contains(a.updateDetail(), ch.label()) || a.updateLabel() != "下载并安装" {
			t.Fatal("unavailable standalone action", a.updateDetail(), a.updateLabel())
		}
	}
	a.update = updateState{channel: fromLocalHome, confirmLocal: true}
	if a.updateLabel() != "允许读取更新" {
		t.Fatal("missing consent action")
	}
	a.update = updateState{channel: fromOfficial}
	a.update.checkStandalone(t.Context(), 0, false)
	if !strings.Contains(a.updateDetail(), "未设置官网更新源") || a.updateLabel() != "检查更新" {
		t.Fatal("generic build must stay offline")
	}
}

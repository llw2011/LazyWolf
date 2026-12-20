//go:build windows

package desktopui

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"lazywolf/internal/client"
	"lazywolf/internal/clientserviceid"
	"lazywolf/internal/ota"
	"lazywolf/internal/otawindows"
)

func TestDesktopFailedUpdateDoesNotClaimRollback(t *testing.T) {
	a := application{hidden: true, page: "update"}
	a.snapshot.Selected = "home"
	a.update = updateState{downloading: true, release: ota.Signed{Signature: "fixture", Manifest: ota.Manifest{Version: "1.2.3"}}}
	a.installResult(errors.New("下载未完成，请稍后重试"))
	if a.updateHeadline() != "未能更新到 1.2.3" || a.updateDetail() != "下载未完成，请稍后重试" ||
		a.updateLabel() != "重新检查" || a.update.downloading || a.update.release != (ota.Signed{}) || a.notice != "" {
		t.Fatal("download failure did not leave a single, retryable result")
	}
	a.update = updateState{installing: true, status: otawindows.Status{Managed: true, Pending: true}}
	a.installResult(errors.New("已取消更新"))
	if a.updateHeadline() != "更新未完成" || a.updateDetail() != "已取消更新" ||
		!a.update.status.Pending || !a.update.status.Managed || a.update.done || a.update.installing {
		t.Fatal("cancelled recovery lost the unfinished transaction")
	}
}

func TestLegacyRollbackCannotBeInstalled(t *testing.T) {
	a := application{page: "update"}
	a.snapshot.Selected = "home"
	a.update.release = ota.Signed{Signature: "earlier-offer"}
	a.update.offer(ota.Signed{Signature: "fixture", Manifest: ota.Manifest{Rollback: true}}, nil)
	if a.update.release != (ota.Signed{}) || a.updateLabel() != "检查更新" || a.updateDetail() != "此更新不适用于当前客户端。" {
		t.Fatal("legacy rollback was offered for download or misreported as current")
	}
}

func TestManagedUpdateSelectsOnlyOriginalEnrollment(t *testing.T) {
	user := t.TempDir()
	explicit := filepath.Join(user, "custom")
	normal := filepath.Join(user, "AppData", "Local", "LazyWolf")
	legacy := filepath.Join(user, "LazyWolfData")
	unrelated := filepath.Join(user, "other", "LazyWolfData")
	for _, root := range []string{explicit, normal, legacy, unrelated} {
		for _, name := range []string{"home", "work"} {
			dir, err := client.Dir(root, name)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			// Deliberately invalid metadata, no credentials. Finding the
			// matching directory needs only the original profile identifier.
			if err := os.WriteFile(filepath.Join(dir, client.ProfileFile), []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	roots := []string{explicit, normal, legacy}
	for _, root := range roots {
		for _, name := range []string{"home", "work"} {
			id := clientserviceid.ID(root, name)
			got := updateProfile("开机连接", id, roots...)
			if got != (updateEnrollment{dir: root, name: name, id: id}) {
				t.Fatal("mismatched original enrollment")
			}
		}
	}
	for _, id := range []string{"invalid", clientserviceid.ID(unrelated, "home"), clientserviceid.ID(legacy, "absent")} {
		if got := updateProfile("home", id, roots...); got != (updateEnrollment{}) {
			t.Fatal("fell back to an unrelated user profile")
		}
	}
	if got := updateProfile("work", "", roots...); got != (updateEnrollment{dir: explicit, name: "work"}) {
		t.Fatal("portable profile unexpectedly changed")
	}
	if got := updateProfile("", "", roots...); got != (updateEnrollment{}) {
		t.Fatal("first launch picked a managed source without an ID")
	}
}

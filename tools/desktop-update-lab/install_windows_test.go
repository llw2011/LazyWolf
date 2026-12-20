//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"lazywolf/internal/client"
	"lazywolf/internal/ota"
	"lazywolf/internal/otawindows"
	"lazywolf/internal/version"
)

const trialVersion = "0.0.1"

// The disposable test child is the previous version. Only its read-only
// version probe is synthetic. The replacement is a signed desktop release.
func TestMain(m *testing.M) {
	if os.Getenv("LAZYWOLF_OTA_TEST_CHILD") == "1" && len(os.Args) == 2 && os.Args[1] == "-version" {
		fmt.Println("LazyWolf Desktop " + trialVersion)
		return
	}
	os.Exit(m.Run())
}

func TestDesktopUpdateLabLiveInstall(t *testing.T) {
	if os.Getenv("LAZYWOLF_OTA_LIVE_INSTALL") != "1" || os.Getenv("LAZYWOLF_OTA_FIXTURES") != "1" {
		t.Skip("requires explicit disposable process test")
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires a non-elevated account")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("LAZYWOLF_OTA_TEST_CHILD") != "1" {
		dir := t.TempDir()
		target := filepath.Join(dir, "standalone-test.exe")
		src, err := os.Open(self)
		if err != nil {
			t.Fatal(err)
		}
		defer src.Close()
		dst, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0700)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(dst, src)
		if dst.Close() != nil || err != nil {
			t.Fatal("could not prepare disposable executable")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, target, "-test.v", "-test.run=^TestDesktopUpdateLabLiveInstall$")
		cmd.Env = append(os.Environ(), "LAZYWOLF_OTA_TEST_CHILD=1", "LAZYWOLF_OTA_TEST_DIR="+dir)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		output, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "live install verified") {
			t.Fatalf("isolated update failed: %v, %s", err, output)
		}
		t.Logf("%s", output)
		return
	}
	if filepath.Base(self) != "standalone-test.exe" || filepath.Dir(self) != os.Getenv("LAZYWOLF_OTA_TEST_DIR") {
		t.Fatal("not the disposable copy")
	}
	version.Version = trialVersion
	f := signedReleaseFixture(t)
	if st, err := otawindows.Inspect(false); err != nil || st.Managed || st.Pending || otawindows.CheckStandaloneLocation() != nil {
		t.Fatal("not a writable standalone client", err)
	}
	local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, prior := os.Lstat(filepath.Join(local, "LazyWolfUpdates"))
	cache, err := otawindows.Cache()
	if err != nil {
		t.Fatal(err)
	}
	if os.IsNotExist(prior) {
		defer os.Remove(cache) // Never remove a nonempty or pre-existing directory.
	}
	log := withActiveStream(t, f, func(ctx context.Context, data string, ping func()) {
		src, err := client.DesktopUpdateSource(data, profileName)
		if err != nil {
			t.Fatal("missing source")
		}
		defer src.Clear()
		ping()
		release, err := ota.Check(ctx, src, ota.Windows)
		if err != nil || release != f.release {
			t.Fatal("check failed")
		}
		file, err := ota.Download(ctx, src, release, cache, func(_, _ int64) { ping() })
		if err != nil {
			t.Fatal("download failed")
		}
		defer os.Remove(file)
		applied := make(chan error, 1)
		go func() { applied <- otawindows.Apply(0, false, release, file) }()
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		var during int
		for {
			select {
			case <-tick.C:
				ping()
				during++
			case err := <-applied:
				if err != nil {
					t.Fatal("apply failed", err)
				}
				got, image, err := otawindows.CommittedDesktop()
				if err != nil || got != release {
					t.Fatal("did not commit the signed image")
				}
				image.Close()
				for n := 0; n < 10; n++ {
					ping()
				}
				t.Logf("live install verified: %s, %d round trips during Apply, 10 after commit", got.Manifest.Version, during)
				return
			case <-ctx.Done():
				t.Fatal("install timed out")
			}
		}
	})
	if strings.Count(log, `"event":"stream_open"`) != 1 || strings.Count(log, `"event":"stream_close"`) != 1 {
		t.Fatal("stream was reopened")
	}
}

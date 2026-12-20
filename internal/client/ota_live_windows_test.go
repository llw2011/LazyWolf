//go:build windows

package client

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lazywolf/internal/ota"
	"lazywolf/internal/paths"
)

// An opt-in, read-only release smoke test. Use a named enrollment of the
// current Windows user, never the Windows service vault. Refuse to fetch
// anything that differs from the signed release already on the build host.
// No installation or control-plane changes. Test cleanup removes all files.
func TestLiveClientReleaseDownloads(t *testing.T) {
	run := flag.Lookup("test.run")
	if run == nil || run.Value.String() != "^TestLiveClientReleaseDownloads$" || os.Getenv("LAZYWOLF_CHECK_PUBLISHED_OTA") != "1" {
		t.Skip("requires explicit live verification")
	}
	name, expected := os.Getenv("LAZYWOLF_OTA_CHECK_PROFILE"), os.Getenv("LAZYWOLF_OTA_CHECK_ORIGIN")
	dir, err := paths.Default()
	if err != nil || expected == "" || ValidName(name) != nil {
		t.Fatal("set the expected origin and profile")
	}
	p, err := Load(dir, name)
	if err != nil || p.ConsoleOrigin != expected || p.Validate() != nil {
		t.Fatal("profile missing or origin changed")
	}
	src, err := DesktopUpdateSource(dir, name)
	if err != nil {
		t.Fatal("local enrollment unavailable")
	}
	defer src.Clear()
	for product, folder := range map[string]string{ota.Windows: "desktop", ota.Android: "android"} {
		t.Run(product, func(t *testing.T) {
			paths, err := filepath.Glob(filepath.Join("..", "..", "artifacts", "releases", folder, "*", product+".lwupdate"))
			if err != nil || len(paths) != 1 {
				t.Fatal("need a single signed local candidate")
			}
			file, err := os.Open(paths[0])
			if err != nil {
				t.Fatal("missing candidate")
			}
			defer file.Close()
			want, _, err := ota.Inspect(file, product)
			if err != nil {
				t.Fatal("candidate signature mismatch")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			offered, err := ota.Check(ctx, src, product)
			if err != nil {
				t.Fatalf("check failed: %v", err)
			}
			if offered != want {
				t.Fatal("unexpected published version")
			}
			var ticks int
			var last int64 = -1
			path, err := ota.Download(ctx, src, offered, t.TempDir(), func(done, total int64) {
				if total != want.Manifest.Size || done <= last || done > total {
					t.Fatal("unexpected byte progress")
				}
				last = done
				ticks++
			})
			if err != nil || ticks < 3 || last != want.Manifest.Size {
				t.Fatalf("download failed after %d bytes: %v", last, err)
			}
			payload, err := os.Open(path)
			if err != nil {
				t.Fatal("download missing")
			}
			defer payload.Close()
			if ota.VerifyFile(payload, want, product) != nil {
				t.Fatal("payload verification failed")
			}
			t.Logf("verified %s %s (%d bytes), %d progress callbacks", product, want.Manifest.Version, last, ticks)
		})
	}
}

//go:build windows

package otawindows

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"lazywolf/internal/ota"
)

// Check the actual Windows GUI subsystem build using the read-only version
// command the updater uses. No tray, GUI, network, SCM or elevation.
func TestPublishedReleaseFixturesDesktopProbe(t *testing.T) {
	run := flag.Lookup("test.run")
	if os.Getenv("LAZYWOLF_OTA_FIXTURES") != "1" || run == nil || run.Value.String() == "" {
		t.Skip("requires a focused, explicitly enabled release test")
	}
	matches, err := filepath.Glob(filepath.Join("..", "..", "artifacts", "releases", "desktop", "*", "windows-amd64.lwupdate"))
	if err != nil || len(matches) != 1 {
		t.Fatal("expected one desktop release")
	}
	f, err := os.Open(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s, _, err := ota.Inspect(f, ota.Windows)
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.Abs(filepath.Join(filepath.Dir(matches[0]), "lazywolf-desktop-"+s.Manifest.Version+"-windows-amd64.exe"))
	if err != nil {
		t.Fatal(err)
	}
	image, err := openLocal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	if err := ota.VerifyFile(image, s, ota.Windows); err != nil {
		t.Fatal(err)
	}
	if err := probe(path, s.Manifest.Version); err != nil {
		t.Fatal("signed desktop version check failed", err)
	}

	// Use the signed image for the actual file switch and read-only probes.
	// Only the predecessor and its restart are synthetic. Never stop a service.
	const prior = "0.0.1"
	i := install{
		exe:     filepath.Join(t.TempDir(), "client.exe"),
		current: prior,
		verify:  func(f *os.File, release ota.Signed) error { return ota.VerifyFile(f, release, ota.Windows) },
		probe: func(file, want string) error {
			if want == prior {
				if b, err := os.ReadFile(file); err != nil || string(b) != prior {
					return errInvalid
				}
				return nil
			}
			return probe(file, want)
		},
		stop: func(record) error { return nil },
	}
	if err := os.WriteFile(i.exe, []byte(prior), 0600); err != nil {
		t.Fatal(err)
	}
	fail := true
	installed := 0
	i.resume = func(_ record, version string) error {
		if version == s.Manifest.Version {
			installed++
			if fail {
				return errors.New("simulated restart failure")
			}
		}
		return nil
	}
	if err := i.run(s, path, "install"); !errors.Is(err, errRestored) || installed != 1 || i.probe(i.exe, prior) != nil {
		t.Fatal("failed update did not restore original file", err)
	}
	if _, err := os.Stat(i.journal()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("first update left a journal", err)
	}
	fail = false
	if err := i.run(s, path, "install"); err != nil || installed != 2 {
		t.Fatal("retry failed", err)
	}
	committed, err := i.read()
	if err != nil || committed.Pending || committed.Current != s || committed.Before != nil ||
		i.checkFile(i.exe, s.Manifest.SHA256, &s) != nil || probe(i.exe, s.Manifest.Version) != nil {
		t.Fatal("signed release did not commit", err)
	}
	got, pinned, err := i.committedDesktop()
	if err != nil || got != s || pinned == nil {
		t.Fatal("old window failed to verify committed release")
	}
	err = probe(pinned.Name(), s.Manifest.Version)
	pinned.Close()
	if err != nil {
		t.Fatal("cannot launch pinned image", err)
	}
	expectRejected := func(target install) {
		t.Helper()
		if _, image, err := target.committedDesktop(); err == nil || image != nil {
			t.Fatal("offered unsafe or redundant relaunch")
		}
	}
	managed := i
	managed.managed = true
	expectRejected(managed)
	current := i
	current.current = s.Manifest.Version
	expectRejected(current)
	pending := committed
	pending.Pending = true
	if i.save(pending) != nil {
		t.Fatal("cannot prepare pending record")
	}
	expectRejected(i)
	if i.save(committed) != nil || os.WriteFile(i.exe, []byte("changed"), 0600) != nil {
		t.Fatal("cannot prepare altered image")
	}
	expectRejected(i)
	t.Logf("signed %s restart failure restored original file, retry committed and probed", s.Manifest.Version)
}

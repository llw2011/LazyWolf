//go:build windows

package otawindows

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/lock"
	"lazywolf/internal/ota"
)

// Fixtures are short text files. The shell, SCM, network and installed
// desktop are never used. Signature checks are tested in internal/ota.
func mockRelease(v string) ota.Signed {
	hash := sha256.Sum256([]byte(v))
	return ota.Signed{Manifest: ota.Manifest{Product: ota.Windows, Version: v, Code: ota.WindowsCode(v), Size: int64(len(v)), SHA256: hex.EncodeToString(hash[:])}, Signature: "mock"}
}

func fixture(t *testing.T) (install, string, ota.Signed) {
	t.Helper()
	base := t.TempDir()
	i := install{exe: filepath.Join(base, "client.bin"), current: "1.0.0",
		stop: func(record) error { return nil }, resume: func(record, string) error { return nil },
		probe: func(path, want string) error {
			data, err := os.ReadFile(path)
			if err != nil || string(data) != want {
				return errInvalid
			}
			return nil
		},
		verify: func(f *os.File, s ota.Signed) error {
			hash, err := digest(f)
			if err != nil || s.Signature != "mock" || s.Manifest.SHA256 != hash {
				return errInvalid
			}
			return nil
		},
	}
	src := filepath.Join(base, "pending.part")
	next := mockRelease("1.0.1")
	for file, v := range map[string]string{i.exe: i.current, src: next.Manifest.Version} {
		if err := os.WriteFile(file, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := i.save(record{Current: mockRelease(i.current)}); err != nil {
		t.Fatal(err)
	}
	return i, src, next
}

func TestPortableUpdateReplaceAccess(t *testing.T) {
	self, err := os.Executable()
	if err != nil || checkReplaceAccess(self) != nil {
		t.Fatal("running test image unexpectedly rejected")
	}
	target := filepath.Join(t.TempDir(), "desktop.exe")
	if os.WriteFile(target, []byte("original"), 0600) != nil || checkReplaceAccess(target) != nil {
		t.Fatal("ordinary user file rejected")
	}
	pinned, err := openLocal(target)
	if err != nil {
		t.Fatal(err)
	}
	busy := checkReplaceAccess(target)
	pinned.Close()
	if !errors.Is(busy, errInUse) {
		t.Fatal("expected in-use warning", busy)
	}
	if err := os.Chmod(target, 0400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(target, 0600)
	if !errors.Is(checkReplaceAccess(target), errLocation) {
		t.Fatal("read-only image should not be offered in-place replacement")
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "original" {
		t.Fatal("preflight altered the file")
	}
}

func TestPortableUpdateReadOnlyDuringSwitch(t *testing.T) {
	for _, late := range []bool{false, true} {
		i, src, s := fixture(t)
		// Use an .exe name to exercise the mapped-image rename fallback.
		path := filepath.Join(filepath.Dir(i.exe), "desktop.exe")
		if err := os.Rename(i.exe, path); err != nil {
			t.Fatal(err)
		}
		i.exe = path
		if err := checkReplaceAccess(path); err != nil {
			t.Fatal(err)
		}
		protect := func(record) error { return os.Chmod(path, 0400) }
		if late {
			i.stop = protect // After staging and writing the pending journal.
		} else if err := protect(record{}); err != nil {
			t.Fatal(err)
		}
		err := i.run(s, src, "install")
		if (!late && !errors.Is(err, errLocation)) || (late && (!errors.Is(err, errRestored) || resultCode(err) != 9)) {
			t.Fatalf("late=%t: wrong result %v", late, err)
		}
		stat, err := os.Stat(path)
		if err != nil || stat.Mode().Perm()&0200 != 0 || i.probe(path, i.current) != nil {
			t.Fatal("read-only attribute or original bytes changed")
		}
		if _, err := os.Stat(i.journal()); !os.IsNotExist(err) {
			t.Fatal("left pending journal")
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResumeTimeoutRequiresVerifiedRecovery(t *testing.T) {
	for _, recoverOK := range []bool{false, true} {
		i, src, s := fixture(t)
		i.resume = func(_ record, version string) error {
			if version == i.current && recoverOK {
				return nil
			}
			return context.DeadlineExceeded
		}
		err := i.run(s, src, "install")
		code := resultCode(err)
		if Restored(err) != recoverOK || Restored(exits[code]) != recoverOK {
			t.Fatalf("wrong rollback notice: restored=%v error=%v code=%d", recoverOK, err, code)
		}
		if recoverOK {
			if code != 12 || !errors.Is(exits[code], ErrResumeTimeout) || i.probe(i.exe, i.current) != nil {
				t.Fatal("verified rollback lost timeout reason or prior version")
			}
		} else if code != 5 || !errors.Is(err, errRecovery) {
			t.Fatal("failed recovery was reported as a timeout")
		}
	}
}

func TestUpdateFailureFeedback(t *testing.T) {
	for _, tc := range []struct {
		code                 syscall.Errno
		before, afterRestore uint32
	}{
		{windows.ERROR_ACCESS_DENIED, 6, 9},
		{windows.ERROR_SHARING_VIOLATION, 7, 10},
		{windows.ERROR_DISK_FULL, 8, 11},
		{windows.ERROR_INVALID_DATA, 1, 4},
	} {
		wrapped := &os.LinkError{Op: "rename", Old: "secret-old", New: "secret-new", Err: tc.code}
		if resultCode(wrapped) != tc.before {
			t.Fatalf("wrong file error for %d", tc.code)
		}
		failed := &restoredFailure{step: "replace", code: tc.code}
		if resultCode(failed) != tc.afterRestore || !errors.Is(failed, errRestored) ||
			!strings.Contains(exits[tc.afterRestore].Error(), "已恢复原版本") {
			t.Fatalf("lost recovery status for %d", tc.code)
		}
	}
	i, src, s := fixture(t)
	i.resume = func(_ record, want string) error {
		if want != i.current {
			return &os.PathError{Op: "start", Path: "private-path", Err: windows.ERROR_ACCESS_DENIED}
		}
		return nil
	}
	err := i.run(s, src, "install")
	var failure *restoredFailure
	if !errors.As(err, &failure) || failure.code != windows.ERROR_ACCESS_DENIED ||
		failure.step != "resume" || resultCode(err) != 4 || strings.Contains(err.Error(), "private-path") {
		t.Fatal("lost diagnostic or misclassified restart failure")
	}
}

func TestAtomicInstallClosesRecoveryAndRejectsManualUndo(t *testing.T) {
	i, src, s := fixture(t)
	old := mockRelease(i.current)
	if err := i.run(s, src, "install"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(i.backup(old.Manifest.SHA256)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unmapped backup retained", err)
	}
	i.current = s.Manifest.Version
	r, err := i.read()
	if err != nil || r.Current != s || r.Previous != (ota.Signed{}) || r.OldVersion != "" || r.Pending || r.Before != nil {
		t.Fatal("commit retained a rollback descriptor", err)
	}
	if (request{Action: "undo"}).valid() || !errors.Is(RecoverInterrupted(0, Status{}, nil), errInvalid) {
		t.Fatal("manual undo still exposed")
	}
	check := func() {
		t.Helper()
		for _, action := range []string{"undo", "recover"} {
			if err := i.run(ota.Signed{}, "", action); !errors.Is(err, errInvalid) || i.probe(i.exe, i.current) != nil {
				t.Fatal("completed installation changed", action, err)
			}
		}
	}
	check()
	// Older clients retained a valid signed backup after success. Its
	// mere existence must never allow the helper to downgrade.
	r.Previous, r.OldVersion, r.OldHash = old, old.Manifest.Version, old.Manifest.SHA256
	if err := i.save(r); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(i.backup(r.OldHash), []byte(r.OldVersion), 0600); err != nil {
		t.Fatal(err)
	}
	check()
	if err := i.run(old, i.backup(r.OldHash), "install"); !errors.Is(err, errInvalid) {
		t.Fatal("accepted signed older version", err)
	}
	next := mockRelease("1.0.2")
	if err := os.WriteFile(src, []byte(next.Manifest.Version), 0600); err != nil {
		t.Fatal(err)
	}
	if err := i.run(next, src, "install"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(i.backup(r.OldHash)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("legacy verified backup was not cleaned up", err)
	}
}

func TestUnsuccessfulSecondUpdateOnlyRestoresCurrentVersion(t *testing.T) {
	i, src, s := fixture(t)
	if err := i.run(s, src, "install"); err != nil {
		t.Fatal(err)
	}
	i.current = s.Manifest.Version
	prior, err := i.read()
	if err != nil {
		t.Fatal(err)
	}
	next := mockRelease("1.0.2")
	if err := os.WriteFile(src, []byte(next.Manifest.Version), 0600); err != nil {
		t.Fatal(err)
	}
	i.resume = func(_ record, v string) error {
		if v == next.Manifest.Version {
			return errInvalid
		}
		return nil
	}
	if err := i.run(next, src, "install"); !errors.Is(err, errRestored) {
		t.Fatal(err)
	}
	if got, err := i.read(); err != nil || got != prior {
		t.Fatal("previous release metadata not restored", err)
	}
	if err := i.run(ota.Signed{}, "", "recover"); !errors.Is(err, errInvalid) || i.probe(i.exe, i.current) != nil {
		t.Fatal("recovery went beyond the failed update", err)
	}
}

func TestLegacyEmptyJournalMatchesInstaller(t *testing.T) {
	i, src, s := fixture(t)
	for _, tc := range []struct {
		marker any
		length int
		hash   string
	}{
		{record{}, 320, "4c8673a560467bb45e141326f08e6a2ed0f65effa4a22a5d7d7ad434182bb752"},
		{legacyRecord{}, 333, "ec97c3132a199fbac8b36b0f2dfd1e7fab16a9473a3f437f634356e96aaafbd0"},
	} {
		data, err := json.Marshal(tc.marker)
		if err != nil || len(data) != tc.length || fmt.Sprintf("%x", sha256.Sum256(data)) != tc.hash {
			t.Fatalf("empty journal no longer matches the installer: %x, %v", sha256.Sum256(data), err)
		}
		if err := os.WriteFile(i.journal(), data, 0600); err != nil {
			t.Fatal(err)
		}
		if r, err := i.read(); err != nil || r != (record{}) {
			t.Fatal("empty marker rejected", tc.length, err)
		}
	}
	if err := os.WriteFile(i.journal(), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := i.run(s, src, "install"); !errors.Is(err, errInvalid) || i.probe(i.journal(), "{}") != nil {
		t.Fatal("unknown marker overwritten", err)
	}
}

func TestLegacyPendingJournalRecovery(t *testing.T) {
	const profile = `profile,"Undo":false,"Running":true,<home>`
	for _, scenario := range []string{"no before", "first update", "prior release", "undo", "mixed formats"} {
		t.Run(scenario, func(t *testing.T) {
			i, _, s := fixture(t)
			old := mockRelease(i.current)
			pending := legacyRecord{
				Current: s, OldHash: old.Manifest.SHA256, OldVersion: i.current,
				Pending: true, Profile: profile, Before: &legacyRecord{},
			}
			switch scenario {
			case "no before":
				pending.Before = nil
			case "prior release", "undo":
				pending.Previous = old
				pending.Undo = scenario == "undo"
				pending.Before = &legacyRecord{Current: old, Profile: profile}
			}
			data, err := json.Marshal(pending)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "mixed formats" {
				// Omit Undo only at the top level. No client wrote this format.
				data = []byte(strings.Replace(string(data), `,"Undo":false`, "", 1))
			}
			if err := os.WriteFile(i.journal(), data, 0600); err != nil {
				t.Fatal(err)
			}
			resumed := false
			i.resume = func(r record, version string) error {
				if version != i.current || r.Profile != profile || r.Undo != pending.Undo {
					t.Fatal("legacy transaction changed")
				}
				resumed = true
				return nil
			}
			err = i.run(ota.Signed{}, "", "recover")
			if scenario == "mixed formats" {
				if !errors.Is(err, errRecovery) || resumed || i.probe(i.journal(), string(data)) != nil {
					t.Fatal("noncanonical record accepted", err)
				}
				return
			}
			if err != nil || !resumed || i.probe(i.exe, i.current) != nil {
				t.Fatal("legacy recovery failed", err)
			}
			if pending.Previous == (ota.Signed{}) {
				if _, err := os.Stat(i.journal()); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("first update journal retained", err)
				}
			} else if got, err := i.read(); err != nil || got != (record{Current: old, Profile: profile}) {
				t.Fatal("prior release not restored", err)
			}
		})
	}
}

func TestCheckedJournalSavePreservesReplacement(t *testing.T) {
	i, _, s := fixture(t)
	pending := record{Pending: true, Current: s}
	if err := i.save(pending); err != nil {
		t.Fatal(err)
	}
	replacement := record{Current: mockRelease("2.0.0")}
	err := i.saveWithCheck(record{Current: s}, func() error {
		if err := i.save(replacement); err != nil {
			t.Fatal(err)
		}
		_, err := i.pendingFile(pending)
		return err
	})
	if !errors.Is(err, errRecovery) {
		t.Fatal("failed pre-rename check ignored", err)
	}
	if got, err := i.read(); err != nil || got != replacement {
		t.Fatal("replacement overwritten", err)
	}
}

func TestFirstUpdateRestoresAbsentJournal(t *testing.T) {
	for _, scenario := range []string{"before switch", "after switch", "retry"} {
		t.Run(scenario, func(t *testing.T) {
			i, src, s := fixture(t)
			if err := os.Remove(i.journal()); err != nil {
				t.Fatal(err)
			}
			var pin *os.File
			if scenario == "before switch" {
				i.stop = func(record) error { return errInvalid }
			}
			i.resume = func(_ record, v string) error {
				if v == s.Manifest.Version {
					return errInvalid
				}
				if scenario == "retry" && pin == nil {
					var err error
					pin, err = openLocal(i.journal())
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { pin.Close() })
				}
				return nil
			}
			err := i.run(s, src, "install")
			if scenario == "retry" {
				if !errors.Is(err, errRecovery) || pin == nil {
					t.Fatal("journal sharing failure did not preserve recovery", err)
				}
				pin.Close()
				if r, err := i.read(); err != nil || !r.Pending {
					t.Fatal("pending journal missing", err)
				}
				if err := i.run(ota.Signed{}, "", "recover"); err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, errRestored) {
				t.Fatal(err)
			}
			if _, err := os.Stat(i.journal()); !errors.Is(err, os.ErrNotExist) || i.probe(i.exe, i.current) != nil {
				t.Fatal("first rollback did not restore original files", err)
			}
			i.stop = func(record) error { return nil }
			i.resume = func(record, string) error { return nil }
			if err := i.run(s, src, "install"); err != nil {
				t.Fatal("could not retry installation", err)
			}
		})
	}
}

func TestRollbackNeverDeletesReplacedJournal(t *testing.T) {
	for _, scenario := range []string{"unknown field", "different record", "identical copy", "format switch"} {
		t.Run(scenario, func(t *testing.T) {
			i, src, s := fixture(t)
			if err := os.Remove(i.journal()); err != nil {
				t.Fatal(err)
			}
			var want string
			i.resume = func(r record, v string) error {
				if v == s.Manifest.Version {
					return errInvalid
				}
				switch scenario {
				case "format switch":
					data, err := json.Marshal(legacyEncoding(&r))
					if err != nil {
						t.Fatal(err)
					}
					want = string(data)
					if err := os.WriteFile(i.journal(), data, 0600); err != nil {
						t.Fatal(err)
					}
				case "unknown field":
					data, err := os.ReadFile(i.journal())
					if err != nil {
						t.Fatal(err)
					}
					want = string(data[:len(data)-1]) + `,"foreign":true}`
					if err := os.WriteFile(i.journal(), []byte(want), 0600); err != nil {
						t.Fatal(err)
					}
				case "different record", "identical copy":
					if scenario == "different record" {
						r = record{Current: mockRelease("2.0.0")}
					}
					if err := i.save(r); err != nil {
						t.Fatal(err)
					}
					data, err := json.Marshal(r)
					if err != nil {
						t.Fatal(err)
					}
					want = string(data)
				}
				return nil
			}
			if err := i.run(s, src, "install"); !errors.Is(err, errRecovery) || want == "" ||
				i.probe(i.journal(), want) != nil || i.probe(i.exe, i.current) != nil {
				t.Fatal("foreign journal changed", err)
			}
		})
	}
}

func TestSharingViolationKeepsOldFileAndAutomaticallyRestarts(t *testing.T) {
	i, src, s := fixture(t)
	// Force a real NTFS sharing violation in the atomic rename. The old
	// executable remains open for reads, never shared for deletion.
	var pin *os.File
	i.stop = func(record) error {
		var err error
		pin, err = openLocal(i.exe)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pin.Close() })
		return nil
	}
	var resumed []string
	i.resume = func(_ record, v string) error {
		resumed = append(resumed, v)
		return i.probe(i.exe, v)
	}
	if err := i.run(s, src, "install"); !errors.Is(err, errRestored) {
		t.Fatal("atomic rename failure not handled", err)
	}
	if pin == nil || !slices.Equal(resumed, []string{i.current}) || i.probe(i.exe, i.current) != nil {
		t.Fatal("old client did not restart", resumed)
	}
	if r, err := i.read(); err != nil || r.Pending || r.Current != mockRelease(i.current) {
		t.Fatal("transaction did not close", err)
	}
}

func TestStartupRecoveryIgnoresLiveUpdateAndCommittedJournals(t *testing.T) {
	i, _, s := fixture(t)
	initial := i.probe
	i.probe = func(string, string) error { t.Fatal("unexpected version probe"); return errInvalid }
	if st, err := i.status(true); err != nil || st.Pending {
		t.Fatal("startup requested recovery without a pending update", err)
	}
	old := mockRelease(i.current)
	pending := record{Pending: true, OldVersion: i.current, OldHash: old.Manifest.SHA256, Previous: old, Current: s}
	l, err := lock.Acquire(i.exe + ".ota.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if err := i.save(pending); err != nil {
		t.Fatal(err)
	}
	if st, err := i.status(true); !errors.Is(err, errBusy) || st.Pending {
		t.Fatal("startup interfered with active installer", err)
	}
	if err := i.run(ota.Signed{}, "", "recover"); !errors.Is(err, errBusy) {
		t.Fatal("recovery raced active installer", err)
	}
	_ = l.Release()
	i.probe = initial
	if st, err := i.status(true); err != nil || !st.Pending {
		t.Fatal("interrupted transaction not detected", err)
	}
	if err := i.save(record{Current: old}); err != nil {
		t.Fatal(err)
	}
	if err := i.run(ota.Signed{}, "", "recover"); !errors.Is(err, errInvalid) {
		t.Fatal("stale pending indication accepted after commit", err)
	}
}

func TestForeignBackupSlotIsNeverOverwrittenOrRemoved(t *testing.T) {
	i, src, s := fixture(t)
	hash := mockRelease(i.current).Manifest.SHA256
	path := i.backup(hash)
	if err := os.WriteFile(path, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	i.discardBackup(hash)
	if err := i.run(s, src, "install"); !errors.Is(err, errInvalid) || i.probe(path, "foreign") != nil {
		t.Fatal("unrelated file was touched", err)
	}
}

func TestInterruptedFirstPortableUpdateFinishesOnlyVerifiedCurrentImage(t *testing.T) {
	i, _, s := fixture(t)
	old := mockRelease(i.current)
	r := record{Current: s, OldHash: old.Manifest.SHA256, OldVersion: i.current, Pending: true}
	if err := i.save(r); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(i.exe, []byte(s.Manifest.Version), 0600); err != nil {
		t.Fatal(err)
	}
	if err := i.run(ota.Signed{}, "", "recover"); !errors.Is(err, errRecovery) {
		t.Fatal("accepted wrong process version", err)
	}
	i.current = s.Manifest.Version
	if err := i.run(ota.Signed{}, "", "recover"); err != nil {
		t.Fatal(err)
	}
	if got, err := i.read(); err != nil || got.Pending || got.Current != s || got.Previous.Signature != "" {
		t.Fatal("first update not finalized")
	}
}

// Only this disposable test image is mapped. It has no service, network,
// desktop UI or installer. The parent holds its stdin open during the swap.
func TestLiveImageTarget(t *testing.T) {
	if os.Getenv("LAZYWOLF_TEST_UPDATE_IMAGE") != "1" {
		t.Skip("child only")
	}
	fmt.Fprintln(os.Stdout, "ready")
	var b [1]byte
	if _, err := io.ReadFull(os.Stdin, b[:]); err != nil {
		t.Fatal(err)
	}
}

func TestRunningImageCanBeAtomicallyReplaced(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dir := t.TempDir()
	image, next := filepath.Join(dir, "fixture.exe"), filepath.Join(dir, "next.bin")
	out, err := os.Create(image)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(out, f)
	if err = errors.Join(err, out.Close()); err != nil {
		t.Fatal(err)
	}
	i := install{exe: image}
	hash, err := digest(f)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := i.stage(f, hash, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = replace(backup, i.backup(hash)); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(next, []byte("new image"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, image, "-test.run=^TestLiveImageTarget$")
	cmd.Env = append(os.Environ(), "LAZYWOLF_TEST_UPDATE_IMAGE=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = in.Write([]byte{1})
		_ = in.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
		if err := os.Remove(i.backup(hash)); err != nil {
			t.Error("backup not releasable after exit", err)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
			t.Error("residual update files", files, err)
		}
	}()
	ready := make([]byte, len("ready"))
	if _, err = io.ReadFull(stdout, ready); err != nil || string(ready) != "ready" {
		t.Fatal("child not ready", err)
	}
	if err := os.Remove(i.backup(hash)); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(image, i.backup(hash)); err != nil {
		t.Fatal(err)
	}
	if !clientsvc.UpdatePair(image, hash) || clientsvc.UpdatePair(image, strings.Repeat("0", 64)) {
		t.Fatal("pending mapped image identity not verified")
	}
	if err := i.detachPending(record{Pending: true, OldHash: hash}); err != nil {
		t.Fatal(err)
	}
	if err := i.checkFile(image, hash, nil); err != nil {
		t.Fatal("mapped alias not removable", err)
	}
	backup, err = i.stage(f, hash, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = replace(backup, i.backup(hash)); err != nil {
		t.Fatal(err)
	}
	if err = replace(next, image); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(image); err != nil || string(data) != "new image" {
		t.Fatal("replacement missing", err)
	}
	if f, err := openLocal(image); err != nil {
		t.Fatal("installed image no longer eligible for verification", err)
	} else {
		f.Close()
	}
	if i.checkFile(i.backup(hash), hash, nil) != nil {
		t.Fatal("mapped rollback image is not verifiable")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 2 {
		t.Fatal("unexpected files besides installed and previous images", files, err)
	}
}

func TestFailureBeforeStopAndCrossProcessExclusion(t *testing.T) {
	i, src, s := fixture(t)
	i.stop = func(record) error { t.Fatal("stopped for invalid candidate"); return nil }
	l, err := lock.Acquire(i.exe + ".ota.lock")
	if err != nil {
		t.Fatal(err)
	}
	if err := i.run(s, src, "install"); !errors.Is(err, errBusy) {
		t.Fatal(err)
	}
	_ = l.Release()
	if err := i.run(mockRelease(i.current), i.exe, "install"); err == nil {
		t.Fatal("same version accepted")
	}
	s.Signature = "bad"
	if err := i.run(s, src, "install"); err == nil {
		t.Fatal("signature not rechecked")
	}
	s.Signature = "mock"
	if err := os.WriteFile(src, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := i.run(s, src, "install"); err == nil {
		t.Fatal("changed download accepted")
	}
	if i.probe(i.exe, i.current) != nil {
		t.Fatal("original changed")
	}
}

func TestFailureRollsBackAndVerifiesRecovery(t *testing.T) {
	i, src, s := fixture(t)
	var trace []string
	i.stop = func(record) error { trace = append(trace, "stop"); return nil }
	i.resume = func(_ record, v string) error {
		trace = append(trace, v)
		if i.probe(i.exe, v) != nil {
			t.Fatal("wrong version at service start")
		}
		if v == s.Manifest.Version {
			return errInvalid
		}
		return nil
	}
	if err := i.run(s, src, "install"); !errors.Is(err, errRestored) {
		t.Fatal(err)
	}
	if !slices.Equal(trace, []string{"stop", "1.0.1", "stop", "1.0.0"}) {
		t.Fatalf("bad rollback order: %v", trace)
	}
	if r, err := i.read(); err != nil || r.Pending || r.Current.Manifest.Version != i.current {
		t.Fatal("rollback not committed")
	}
}

func TestInterruptedSwitchConservativeRecovery(t *testing.T) {
	for _, scenario := range []string{"before rename", "after rename", "foreign replacement", "corrupt backup"} {
		t.Run(scenario, func(t *testing.T) {
			i, _, s := fixture(t)
			old := mockRelease(i.current)
			r := record{Pending: true, OldVersion: i.current, OldHash: old.Manifest.SHA256, Previous: old, Current: s}
			if err := i.save(r); err != nil {
				t.Fatal(err)
			}
			backup, active := i.current, s.Manifest.Version
			switch scenario {
			case "before rename":
				active = i.current
			case "foreign replacement":
				active = "foreign"
			case "corrupt backup":
				backup = "corrupt"
			}
			if err := os.WriteFile(i.exe, []byte(active), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(i.backup(r.OldHash), []byte(backup), 0600); err != nil {
				t.Fatal(err)
			}
			err := i.run(ota.Signed{}, "", "recover")
			if backup == "corrupt" || active == "foreign" {
				if !errors.Is(err, errRecovery) || i.probe(i.exe, active) != nil {
					t.Fatal("unexpected image overwritten")
				}
			} else if err != nil || i.probe(i.exe, i.current) != nil {
				t.Fatal("failed recovery", err)
			}
		})
	}
}

func TestUntrustedRequestsAndStaleServiceState(t *testing.T) {
	for _, leaf := range []string{"../file", "C:/test.exe", "lazywolf-12.part:stream", "lazywolf-.part", "lazywolf-1.part.exe", "lazywolf-123.part"} {
		r := request{Action: "install", Release: mockRelease("2.0.0"), Leaf: leaf}
		if r.valid() {
			t.Fatalf("accepted untrusted descriptor %q", leaf)
		}
	}
	if (request{Action: "recover", Leaf: "anything"}).valid() || (request{Action: "run"}).valid() {
		t.Fatal("unexpected helper command")
	}
	v := clientsvc.DesktopView{Phase: "已连接", Version: "1.2.0", PID: 42, Profile: strings.Repeat("a", 64)}
	online, offline := record{Profile: v.Profile, Connected: true}, record{Profile: v.Profile}
	if !healthy(v, v.Version, online) || healthy(v, "1.2.1", online) || healthy(v, v.Version, record{Profile: strings.Repeat("b", 64)}) {
		t.Fatal("version not checked")
	}
	v.Phase = "等待网络"
	if healthy(v, v.Version, online) || !healthy(v, v.Version, offline) {
		t.Fatal("a previously connected tunnel did not recover")
	}
	v.PID = 0
	if healthy(v, v.Version, offline) {
		t.Fatal("stale state accepted")
	}
}

package main

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/store"
)

// captureStdout runs f with os.Stdout redirected and returns what it wrote.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() { os.Stdout = old }()
	f()
	w.Close()
	os.Stdout = old
	return <-done
}

// tree lists every file and directory under dir with size and mtime.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out[p] = fi.Mode().String() + " " + strconv.FormatInt(fi.Size(), 10) + " " + fi.ModTime().Format(time.RFC3339Nano)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDoctorReadOnlyOnFreshMachine(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "LazyWolf")
	out := captureStdout(t, func() { cmdDoctor([]string{"-data", dir}) })
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("doctor created the data dir (stat err %v)", err)
	}
	if got := tree(t, parent); len(got) != 1 {
		t.Fatalf("doctor created files: %v", got)
	}
	if !strings.Contains(out, "data dir: not initialized") {
		t.Fatalf("doctor output:\n%s", out)
	}
	assertNoKeyMaterial(t, out)
}

func TestDoctorReadOnlyOnEmptyAndInitializedDir(t *testing.T) {
	// An existing but empty data dir: state.json is reported absent and
	// nothing is written into the directory.
	empty := t.TempDir()
	out := captureStdout(t, func() { cmdDoctor([]string{"-data", empty}) })
	if got := tree(t, empty); len(got) != 1 {
		t.Fatalf("doctor wrote into an empty data dir: %v", got)
	}
	if !strings.Contains(out, store.FileName+": absent: not initialized") {
		t.Fatalf("doctor output:\n%s", out)
	}

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	before := tree(t, dir)
	time.Sleep(20 * time.Millisecond) // a rewrite would show a newer mtime
	out = captureStdout(t, func() { cmdDoctor([]string{"-data", dir}) })
	after := tree(t, dir)
	if strings.Join(sortedKV(before), "\n") != strings.Join(sortedKV(after), "\n") {
		t.Fatalf("doctor changed the data dir:\nbefore %v\nafter  %v", before, after)
	}
	if strings.Contains(out, "not initialized") {
		t.Fatalf("initialized dir reported as not initialized:\n%s", out)
	}
	assertNoKeyMaterial(t, out)
}

func TestFirewallSettingsReadOnly(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "LazyWolf")
	set, ok, err := fwSettings(dir)
	if err != nil || ok || set.ListenPort != store.DefaultSettings().ListenPort {
		t.Fatalf("fresh: %+v %v %v", set, ok, err)
	}
	if got := tree(t, parent); len(got) != 1 {
		t.Fatalf("fwSettings created files: %v", got)
	}
	empty := t.TempDir()
	if _, ok, err := fwSettings(empty); ok || err != nil {
		t.Fatalf("empty dir: %v %v", ok, err)
	}
	if got := tree(t, empty); len(got) != 1 {
		t.Fatalf("fwSettings wrote into an empty dir: %v", got)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	before := tree(t, dir)
	set, ok, err = fwSettings(dir)
	if err != nil || !ok || set.ListenPort == 0 {
		t.Fatalf("initialized: %+v %v %v", set, ok, err)
	}
	if after := tree(t, dir); strings.Join(sortedKV(before), "\n") != strings.Join(sortedKV(after), "\n") {
		t.Fatalf("fwSettings changed the data dir")
	}
}

func sortedKV(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+" "+v)
	}
	sort.Strings(out)
	return out
}

func assertNoKeyMaterial(t *testing.T, out string) {
	t.Helper()
	for _, bad := range []string{"PrivateKey", "private_key", "PresharedKey", "preshared_key"} {
		if strings.Contains(out, bad) {
			t.Fatalf("output mentions %s:\n%s", bad, out)
		}
	}
}

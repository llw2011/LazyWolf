package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveRejectsExeDir(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip("no executable path")
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	for _, d := range []string{filepath.Dir(exe), filepath.Join(filepath.Dir(exe), "data")} {
		if _, err := Resolve(d); err == nil {
			t.Errorf("Resolve(%q) accepted a dir inside the exe dir", d)
		}
	}
}

func TestResolveAbsolute(t *testing.T) {
	d := t.TempDir()
	got, err := Resolve(d)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(got) {
		t.Errorf("Resolve(%q) = %q, not absolute", d, got)
	}
}

func TestWithin(t *testing.T) {
	base := filepath.Join(t.TempDir(), "app")
	cases := []struct {
		p    string
		want bool
	}{
		{base, true},
		{filepath.Join(base, "x"), true},
		{base + "x", false},
		{filepath.Dir(base), false},
	}
	for _, c := range cases {
		if got := within(c.p, base); got != c.want {
			t.Errorf("within(%q, %q) = %v, want %v", c.p, base, got, c.want)
		}
	}
}

func TestEnsureCreatesAndRestricts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "LazyWolf")
	if Exists(dir) {
		t.Fatal("dir exists before Ensure")
	}
	if err := Ensure(dir); err != nil {
		t.Fatal(err)
	}
	if !Exists(dir) {
		t.Fatal("Ensure did not create dir")
	}
	ok, detail, err := CheckRestricted(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Errorf("dir not restricted after Ensure: %s", detail)
	}
	// Files created afterwards must still be usable by the current user.
	f := filepath.Join(dir, "probe")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatalf("write in restricted dir: %v", err)
	}
	if err := Ensure(dir); err != nil { // idempotent
		t.Fatal(err)
	}
}

// TestRestrictFile: Restrict also works on a single file (the console
// CLI's -qr PNG): owner-only afterwards, content untouched.
func TestRestrictFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "claim.png")
	if err := os.WriteFile(p, []byte("png"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := CheckRestricted(p); err != nil || ok {
		t.Fatalf("a new file is already restricted? %v %v", ok, err)
	}
	if err := Restrict(p); err != nil {
		t.Fatal(err)
	}
	if ok, detail, err := CheckRestricted(p); err != nil || !ok {
		t.Fatalf("after Restrict: %v %s", err, detail)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "png" {
		t.Fatalf("content: %q %v", b, err)
	}
	if fi, err := os.Stat(p); err != nil || fi.IsDir() || fi.Mode().Perm()&0o111 != 0 {
		t.Fatalf("file mode: %v %v", fi.Mode(), err)
	}
}

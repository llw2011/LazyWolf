package folderfs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func tmpFS(t *testing.T) (*FS, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "in.txt"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &FS{Root: root}, root
}

func TestListAndRead(t *testing.T) {
	f, _ := tmpFS(t)
	ents, err := f.List(".")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, e := range ents {
		names[e.Name] = e.Type
	}
	if names["hello.txt"] != "file" || names["sub"] != "dir" {
		t.Fatalf("list: %+v", ents)
	}
	data, err := f.Read("hello.txt", 0)
	if err != nil || string(data) != "hi" {
		t.Fatalf("read: %q %v", data, err)
	}
	data, err = f.Read("sub/in.txt", 0)
	if err != nil || string(data) != "inside" {
		t.Fatalf("nested read: %q %v", data, err)
	}
}

func TestWriteMkdirRemove(t *testing.T) {
	f, root := tmpFS(t)
	if err := f.Write("sub/new.txt", []byte("created"), 0); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "sub", "new.txt"))
	if err != nil || string(got) != "created" {
		t.Fatalf("wrote: %q %v", got, err)
	}
	if err := f.Mkdir("sub/empty"); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove("sub/new.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "sub", "new.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("file still present")
	}
	if err := f.Remove("sub/empty"); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove("sub"); err == nil || !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("expected not empty, got %v", err)
	}
}

func TestCannotDeleteRoot(t *testing.T) {
	f, root := tmpFS(t)
	for _, rel := range []string{"", ".", "./"} {
		if err := f.Remove(rel); !errors.Is(err, ErrRoot) {
			t.Fatalf("remove %q: %v", rel, err)
		}
	}
	if err := f.Write(".", []byte("x"), 0); !errors.Is(err, ErrRoot) {
		t.Fatalf("write root: %v", err)
	}
	if _, err := os.Lstat(root); err != nil {
		t.Fatal("root was removed")
	}
}

func TestRejectEscape(t *testing.T) {
	f, root := tmpFS(t)
	outside := filepath.Join(filepath.Dir(root), "secret.txt")
	if err := os.WriteFile(outside, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(outside) })
	for _, rel := range []string{
		"..",
		"../secret.txt",
		"sub/../../secret.txt",
		"..\\secret.txt",
		"sub/../../../secret.txt",
	} {
		if _, err := f.Resolve(rel); !errors.Is(err, ErrEscape) && !errors.Is(err, ErrInvalid) {
			t.Errorf("resolve %q: %v", rel, err)
		}
		if _, err := f.Read(rel, 0); !errors.Is(err, ErrEscape) && !errors.Is(err, ErrInvalid) {
			t.Errorf("read %q: %v", rel, err)
		}
	}
	abs := filepath.Join(root, "hello.txt")
	if _, err := f.Resolve(abs); !errors.Is(err, ErrInvalid) {
		t.Errorf("abs path accepted: %v", err)
	}
}

func TestRejectSymlinkEscape(t *testing.T) {
	f, root := tmpFS(t)
	outside := filepath.Join(filepath.Dir(root), "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(outside) })
	link := filepath.Join(root, "out.link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink not permitted: %v", err)
	}
	if _, err := f.Read("out.link", 0); !errors.Is(err, ErrEscape) {
		t.Fatalf("symlink read: %v", err)
	}
	if _, err := f.Resolve("out.link"); !errors.Is(err, ErrEscape) {
		t.Fatalf("symlink resolve: %v", err)
	}
	// A symlink directory that leaves the folder must also fail.
	outDir := filepath.Join(filepath.Dir(root), "out-dir")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outDir) })
	if err := os.WriteFile(filepath.Join(outDir, "x.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outDir, filepath.Join(root, "leave")); err != nil {
		t.Skipf("dir symlink not permitted: %v", err)
	}
	if _, err := f.List("leave"); !errors.Is(err, ErrEscape) {
		t.Fatalf("list via dir symlink: %v", err)
	}
	if _, err := f.Read("leave/x.txt", 0); !errors.Is(err, ErrEscape) {
		t.Fatalf("read via dir symlink: %v", err)
	}
}

func TestSymlinkInsideFolderStillWorks(t *testing.T) {
	f, root := tmpFS(t)
	if err := os.Symlink(filepath.Join(root, "hello.txt"), filepath.Join(root, "alias.txt")); err != nil {
		t.Skipf("symlink not permitted: %v", err)
	}
	ents, err := f.List(".")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range ents {
		if e.Name == "alias.txt" {
			found = true
			if e.Type != "symlink" {
				t.Fatalf("expected symlink type, got %q", e.Type)
			}
		}
	}
	if !found {
		t.Fatal("alias missing")
	}
	// Resolve follows an in-folder link; read may then open the target.
	got, err := f.Read("alias.txt", 0)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hi" {
		t.Fatalf("read alias: %q", got)
	}
}

func TestRejectDataDir(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"state.json", "lazywolf.lock", "secrets.dpapi"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !LooksLikeDataDir(root) {
		t.Fatal("expected data dir")
	}
	f := &FS{Root: root}
	if _, err := f.List("."); !errors.Is(err, ErrForbidden) {
		t.Fatalf("list data dir: %v", err)
	}
	clean := t.TempDir()
	if LooksLikeDataDir(clean) {
		t.Fatal("empty dir looks like data")
	}
	f2 := &FS{Root: clean, Forbidden: []string{clean}}
	if _, err := f2.List("."); !errors.Is(err, ErrForbidden) {
		t.Fatalf("explicit forbidden: %v", err)
	}
}

func TestPrivateSharePaths(t *testing.T) {
	root := t.TempDir()
	for _, sub := range []string{
		".SSH", ".gnupg", ".aws", ".kube", ".azure", ".codex", ".android", ".remote-tools", "AppData", "Signing-Backup", "config/secure", ".ssh. ",
	} {
		if !privatePath(filepath.Join(root, sub, "child")) {
			t.Errorf("unprotected path %q", sub)
		}
	}
	for _, sub := range []string{"secure", "a/config/example", ".ssh-example", "data/appdata-sample"} {
		if privatePath(filepath.Join(root, sub)) {
			t.Errorf("unrelated folder blocked %q", sub)
		}
	}
}

func TestPrivateShareDataDescendants(t *testing.T) {
	f, root := tmpFS(t)
	data := filepath.Join(root, "sub", "other-data")
	if err := os.MkdirAll(filepath.Join(data, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"state.json", "lazywolf.lock", "secrets.dpapi"} {
		if err := os.WriteFile(filepath.Join(data, name), []byte("test"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := f.List("sub")
	if err != nil || len(entries) != 1 || entries[0].Name != "in.txt" {
		t.Fatalf("unexpected listing: %v, %v", entries, err)
	}
	if _, err := f.Read("sub/other-data/state.json", 0); !errors.Is(err, ErrForbidden) {
		t.Fatalf("direct read: %v", err)
	}
	if err := f.Write("sub/other-data/nested/new", nil, 0); !errors.Is(err, ErrForbidden) {
		t.Fatalf("nested write: %v", err)
	}
	f.Root = filepath.Join(data, "nested")
	if err := f.Check(); !errors.Is(err, ErrForbidden) {
		t.Fatalf("share nested path: %v", err)
	}
}

func TestPrivateShareLink(t *testing.T) {
	f, root := tmpFS(t)
	dir := filepath.Join(root, ".ssh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(root, "alias")); err != nil {
		t.Skipf("directory symlinks unavailable: %v", err)
	}
	if err := f.Write("alias/file", nil, 0); !errors.Is(err, ErrForbidden) {
		t.Fatalf("write via alias: %v", err)
	}
	if entries, err := f.List("."); err != nil || len(entries) != 2 {
		t.Fatalf("private directory or its alias listed: %v, %v", entries, err)
	}
}

func TestRejectDataDirParentAndChild(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"state.json", "lazywolf.lock", "secrets.dpapi"} {
		if err := os.WriteFile(filepath.Join(data, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inside := filepath.Join(data, "notes")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inside, "a.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(base, "docs")
	if err := os.Mkdir(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sibling, "ok.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	if !Overlaps(data, data) || !Overlaps(inside, data) || !Overlaps(base, data) {
		t.Fatal("expected overlap for exact, child, and parent")
	}
	if Overlaps(sibling, data) {
		t.Fatal("sibling must not overlap the data dir")
	}

	for _, root := range []string{data, inside, base} {
		f := &FS{Root: root, Forbidden: []string{data}}
		if _, err := f.List("."); !errors.Is(err, ErrForbidden) {
			t.Fatalf("list workspace %q: %v", root, err)
		}
	}
	f := &FS{Root: sibling, Forbidden: []string{data}}
	got, err := f.Read("ok.txt", 0)
	if err != nil || string(got) != "ok" {
		t.Fatalf("sibling allowed: %q %v", got, err)
	}
}

func TestTooLarge(t *testing.T) {
	f, _ := tmpFS(t)
	if err := f.Write("big.bin", bytes.Repeat([]byte("a"), 8), 4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("write: %v", err)
	}
	if err := os.WriteFile(filepath.Join(f.Root, "big.bin"), bytes.Repeat([]byte("b"), 8), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Read("big.bin", 4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("read: %v", err)
	}
}

func TestWriteDoesNotFollowSymlink(t *testing.T) {
	f, root := tmpFS(t)
	outside := filepath.Join(filepath.Dir(root), "target.txt")
	if err := os.WriteFile(outside, []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(outside) })
	if err := os.Symlink(outside, filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlink not permitted: %v", err)
	}
	if err := f.Write("link.txt", []byte("pwn"), 0); err == nil {
		t.Fatal("write over symlink should fail")
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "orig" {
		t.Fatalf("outside changed: %q %v", got, err)
	}
}

func TestWindowsSeparatorVariants(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows separators")
	}
	f, _ := tmpFS(t)
	data, err := f.Read(`sub\in.txt`, 0)
	if err != nil || string(data) != "inside" {
		t.Fatalf("backslash path: %q %v", data, err)
	}
}

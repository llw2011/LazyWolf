package folderfs

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// Unlike symlinks, a junction in the user's temporary directory needs no
// special privilege on NTFS. No user-provided text is sent to cmd.
func TestWindowsFolderJunction(t *testing.T) {
	if localVolume("\\\\server\\share\\path") {
		t.Fatal("UNC accepted")
	}
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	outside := filepath.Join(parent, "outside")
	for _, dir := range []string{root, filepath.Join(outside, "sub")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", "mklink", "/j", "root\\door", "outside")
	cmd.Dir = parent
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		t.Fatalf("create test directory junction: %v", err)
	}
	for _, name := range []string{"door", "door\\sub"} {
		fs := FS{Root: filepath.Join(root, name)}
		if err := fs.Check(); !errors.Is(err, ErrForbidden) {
			t.Fatalf("redirected workspace: %v", err)
		}
	}
	fs := FS{Root: root}
	if _, err := fs.List("door"); !errors.Is(err, ErrEscape) {
		t.Fatalf("list outside: %v", err)
	}
	if err := fs.Write("door/test.txt", []byte("denied"), 0); !errors.Is(err, ErrEscape) {
		t.Fatalf("write outside: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "test.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("outside file changed")
	}
}

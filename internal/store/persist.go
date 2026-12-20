package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// targetReplaceUncertainError marks only the final target replacement, whose
// outcome may be unknown if the filesystem reports an error.
type targetReplaceUncertainError struct{ err error }

func (e *targetReplaceUncertainError) Error() string { return e.err.Error() }
func (e *targetReplaceUncertainError) Unwrap() error { return e.err }

// writeAtomic replaces dir/name with data: temp file + fsync + rename,
// after copying the previous dir/name to dir/bak (exactly one backup).
func writeAtomic(dir, name, bak string, data []byte) error {
	tmp, err := writeTemp(dir, name+".tmp-*", data)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // no-op after a successful rename

	path := filepath.Join(dir, name)
	if prev, err := os.ReadFile(path); err == nil {
		btmp, err := writeTemp(dir, bak+".tmp-*", prev)
		if err != nil {
			return err
		}
		if err := rename(btmp, filepath.Join(dir, bak)); err != nil {
			os.Remove(btmp)
			return fmt.Errorf("store: rotate %s: %w", bak, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("store: read previous %s: %w", name, err)
	}
	if err := rename(tmp, path); err != nil {
		return &targetReplaceUncertainError{err: fmt.Errorf("store: replace %s: %w", name, err)}
	}
	syncDir(dir)
	return nil
}

// WriteFileAtomic replaces dir/name with data (temp file + fsync + rename,
// no backup). For other packages that keep small state files (the client
// profile store); the server's own files go through writeAtomic.
func WriteFileAtomic(dir, name string, data []byte) error {
	tmp, err := writeTemp(dir, name+".tmp-*", data)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // no-op after a successful rename
	if err := rename(tmp, filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("store: replace %s: %w", name, err)
	}
	syncDir(dir)
	return nil
}

// writeTemp creates a temp file in dir, writes data, fsyncs and closes it.
func writeTemp(dir, pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("store: create temp file: %w", err)
	}
	name := f.Name()
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(name)
		return "", fmt.Errorf("store: write temp file: %w", err)
	}
	return name, nil
}

// syncDir makes the rename durable on POSIX systems. Windows cannot fsync
// a directory handle opened this way; NTFS journals the rename itself.
func syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

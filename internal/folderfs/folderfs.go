package folderfs

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const MaxFileBytes = 32 << 20

var (
	ErrEscape    = errors.New("path is outside the authorized folder")
	ErrRoot      = errors.New("the authorized folder root cannot be deleted")
	ErrNotEmpty  = errors.New("directory is not empty")
	ErrForbidden = errors.New("this directory cannot be used as a workspace")
	ErrInvalid   = errors.New("invalid path")
	ErrMissing   = errors.New("shared folder is missing")
	ErrIsDir     = errors.New("path is a directory")
	ErrNotDir    = errors.New("path is not a directory")
	ErrTooLarge  = errors.New("file is too large")
)

// Entry is a directory listing row. Symlink targets are not included, so a
// link that points outside the folder cannot leak that location.
type Entry struct {
	Name    string    `json:"name"`
	Type    string    `json:"type"` // file, dir, or symlink
	Size    int64     `json:"size,omitempty"`
	ModTime time.Time `json:"mtime,omitempty"`
}

// FS is a path-confined view of an authorized folder.
type FS struct {
	Root      string
	Forbidden []string
}

// LooksLikeDataDir reports whether dir appears to be a LazyWolf data
// directory (state, sealed secrets, and the instance lock). Those
// directories and their keys must not be used as a workspace.
func LooksLikeDataDir(dir string) bool {
	if dir == "" {
		return false
	}
	need := []string{"state.json", "lazywolf.lock"}
	for _, name := range need {
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			return false
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "secrets.dpapi")); err == nil {
		return true
	}
	_, err := os.Lstat(filepath.Join(dir, "secrets"))
	return err == nil
}

// Apply the same policy when a user shares a parent folder, when a helper
// receives an existing share and when a protected subfolder is created later.
// Check names before opening them, then check the canonical path as well.
func privatePath(abs string) bool {
	path := strings.TrimPrefix(filepath.ToSlash(abs[len(filepath.VolumeName(abs)):]), "/")
	previous := ""
	for i, part := range strings.Split(path, "/") {
		part = strings.ToLower(strings.TrimRight(part, " ."))
		if i == 0 && runtime.GOOS == "windows" {
			switch part {
			case "windows", "program files", "program files (x86)", "programdata":
				return true
			}
		}
		switch part {
		case ".ssh", ".gnupg", ".aws", ".kube", ".azure", ".codex", ".android", ".remote-tools", "appdata", "signing-backup":
			return true
		case "secure":
			if previous == "config" {
				return true
			}
		}
		previous = part
	}
	return false
}

// A request for data/secrets/file may skip listing the data folder entirely.
func insideDataDir(path, stop string) bool {
	for path != stop {
		parent := filepath.Dir(path)
		if path == parent {
			break
		}
		if LooksLikeDataDir(path) {
			return true
		}
		path = parent
	}
	return false
}

func (f *FS) resolveRoot() (string, error) {
	if !filepath.IsAbs(f.Root) || filepath.Clean(f.Root) != f.Root {
		return "", ErrInvalid
	}
	if filepath.Dir(f.Root) == f.Root || privatePath(f.Root) || !localVolume(f.Root) {
		return "", ErrForbidden
	}
	abs, err := filepath.Abs(f.Root)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		if privatePath(resolved) || !localVolume(resolved) || filepath.Dir(resolved) == resolved {
			return "", ErrForbidden
		}
		abs = resolved
	} else if errors.Is(err, os.ErrPermission) {
		return "", ErrForbidden
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: %v", ErrEscape, err)
	}
	fi, err := os.Lstat(abs)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrMissing
	}
	if err != nil {
		return "", err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return "", ErrMissing
	}
	if insideDataDir(abs, "") || f.forbidden(abs) {
		return "", ErrForbidden
	}
	return abs, nil
}

func (f *FS) forbidden(abs string) bool {
	for _, raw := range f.Forbidden {
		if Overlaps(abs, raw) {
			return true
		}
	}
	return false
}

// canonical returns a cleaned absolute path, evaluating symlinks when
// they exist. On Windows the result is lowercased so enclosure checks
// are case-insensitive.
func canonical(p string) (string, bool) {
	if strings.TrimSpace(p) == "" {
		return "", false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	} else {
		abs = filepath.Clean(abs)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	if runtime.GOOS == "windows" {
		abs = strings.ToLower(abs)
	}
	return abs, abs != "" && abs != "."
}

// Overlaps reports whether a and b are the same location, or one path
// contains the other. A workspace must not be a data directory, sit
// inside one, or be a parent/ancestor that would expose it.
func Overlaps(a, b string) bool {
	na, ok1 := canonical(a)
	nb, ok2 := canonical(b)
	if !ok1 || !ok2 {
		return false
	}
	return enclosed(na, nb) || enclosed(nb, na)
}

// Resolve maps a path relative to the authorized root onto a real path
// inside it. Absolute paths, ".." escapes, and symlinks that leave the
// root are rejected. rel empty or "." is the root itself.
func (f *FS) Resolve(rel string) (string, error) {
	root, err := f.resolveRoot()
	if err != nil {
		return "", err
	}
	return f.resolveFrom(root, rel)
}

func (f *FS) resolveFrom(root, rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	rel = strings.ReplaceAll(rel, "\\", "/")
	if rel == "" || rel == "." {
		return root, nil
	}
	if filepath.IsAbs(rel) || filepath.IsAbs(filepath.FromSlash(rel)) || strings.Contains(rel, ":") {
		return "", fmt.Errorf("%w: path must be relative to the authorized folder", ErrInvalid)
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." {
		return root, nil
	}
	if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", ErrEscape
	}
	if strings.Contains(clean, "\x00") {
		return "", ErrInvalid
	}
	candidate := filepath.Clean(filepath.Join(root, clean))
	if privatePath(candidate) {
		return "", ErrForbidden
	}
	if !enclosed(root, candidate) || !localComponents(root, clean, true) {
		return "", ErrEscape
	}
	resolved, err := resolveExisting(candidate)
	if err != nil {
		return "", err
	}
	if !enclosed(root, resolved) {
		return "", ErrEscape
	}
	if privatePath(resolved) || insideDataDir(resolved, root) || f.forbidden(resolved) {
		return "", ErrForbidden
	}
	return resolved, nil
}

// Keep the final operation relative to an open directory handle. Validating
// a string alone cannot confine I/O if a child is replaced during a request.
func (f *FS) target(rel string) (*os.Root, string, error) {
	root, err := f.resolveRoot()
	if err != nil {
		return nil, "", err
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", err
	}
	abs, err := f.resolveFrom(root, rel)
	if err != nil {
		dir.Close()
		return nil, "", err
	}
	name, err := filepath.Rel(root, abs)
	if err != nil || !filepath.IsLocal(name) {
		dir.Close()
		return nil, "", ErrEscape
	}
	return dir, name, nil
}

func resolveExisting(path string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		// A dangling or circular link is not a usable path inside the folder.
		return "", fmt.Errorf("%w: %v", ErrEscape, err)
	}
	// The final component may not exist yet (create/mkdir). Resolve the
	// parent, then re-join the name without following a last-hop link.
	parent, name := filepath.Split(path)
	if parent == "" || name == "" {
		return path, nil
	}
	parent = filepath.Clean(parent)
	if resolved, err := filepath.EvalSymlinks(parent); err == nil {
		return filepath.Join(resolved, name), nil
	} else if errors.Is(err, os.ErrNotExist) {
		return path, nil
	} else {
		return "", fmt.Errorf("%w: %v", ErrEscape, err)
	}
}

func enclosed(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	sep := string(os.PathSeparator)
	if rel == ".." || strings.HasPrefix(rel, ".."+sep) {
		return false
	}
	return true
}

// Check tests enumeration, even for an empty directory. No names or file
// contents leave the machine and the check never creates a temporary file.
func (f *FS) Check() error {
	root, err := f.resolveRoot()
	if err != nil {
		return err
	}
	dir, err := os.Open(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	_, err = dir.ReadDir(1)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (f *FS) List(rel string) ([]Entry, error) {
	root, name, err := f.target(rel)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, ErrNotDir
	}
	dir, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		child := filepath.Join(name, e.Name())
		abs := filepath.Join(root.Name(), child)
		if privatePath(abs) {
			continue
		}
		item := Entry{Name: e.Name(), Type: "file"}
		info, err := root.Lstat(child)
		if err == nil {
			item.ModTime = info.ModTime().UTC()
			item.Size = info.Size()
			mode := info.Mode()
			switch {
			case mode&os.ModeSymlink != 0:
				if _, err := f.resolveFrom(root.Name(), child); err != nil {
					continue
				}
				item.Type = "symlink"
				item.Size = 0
			case info.IsDir():
				if LooksLikeDataDir(abs) {
					continue
				}
				item.Type = "dir"
				item.Size = 0
			}
		} else if e.IsDir() {
			item.Type = "dir"
		}
		out = append(out, item)
	}
	return out, nil
}

func (f *FS) Stat(rel string) (Entry, error) {
	root, name, err := f.target(rel)
	if err != nil {
		return Entry{}, err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if err != nil {
		return Entry{}, err
	}
	item := Entry{Name: info.Name(), Type: "file", Size: info.Size(), ModTime: info.ModTime().UTC()}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		item.Type = "symlink"
		item.Size = 0
	case info.IsDir():
		item.Type = "dir"
		item.Size = 0
	}
	return item, nil
}

func (f *FS) Read(rel string, max int64) ([]byte, error) {
	if max <= 0 || max > MaxFileBytes {
		max = MaxFileBytes
	}
	root, name, err := f.target(rel)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, ErrIsDir
	}
	if info.Size() > max {
		return nil, ErrTooLarge
	}
	fip, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer fip.Close()
	st, err := fip.Stat()
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, ErrIsDir
	}
	if st.Size() > max {
		return nil, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(fip, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, ErrTooLarge
	}
	return data, nil
}

func (f *FS) Write(rel string, data []byte, max int64) error {
	if max <= 0 || max > MaxFileBytes {
		max = MaxFileBytes
	}
	if int64(len(data)) > max {
		return ErrTooLarge
	}
	if rel == "" || rel == "." {
		return fmt.Errorf("%w: cannot overwrite the authorized folder root", ErrRoot)
	}
	root, name, err := f.target(rel)
	if err != nil {
		return err
	}
	defer root.Close()
	if name == "." {
		return ErrRoot
	}
	if info, err := root.Lstat(name); err == nil {
		if info.IsDir() {
			return ErrIsDir
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: cannot overwrite a symbolic link", ErrInvalid)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmpName := filepath.Join(filepath.Dir(name), ".lw-write-"+rand.Text())
	tmp, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = root.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpName, name); err != nil {
		return err
	}
	ok = true
	return nil
}

func (f *FS) Mkdir(rel string) error {
	if rel == "" || rel == "." {
		return fmt.Errorf("%w: the authorized folder already exists", ErrInvalid)
	}
	root, name, err := f.target(rel)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Mkdir(name, 0o700)
}

func (f *FS) Remove(rel string) error {
	if rel == "" || rel == "." {
		return ErrRoot
	}
	root, name, err := f.target(rel)
	if err != nil {
		return err
	}
	defer root.Close()
	if name == "." {
		return ErrRoot
	}
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if info.IsDir() {
		dir, err := root.Open(name)
		if err != nil {
			return err
		}
		entries, err := dir.ReadDir(1)
		dir.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if len(entries) > 0 {
			return ErrNotEmpty
		}
	}
	return root.Remove(name)
}

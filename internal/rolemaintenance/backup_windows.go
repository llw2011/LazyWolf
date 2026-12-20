//go:build windows

package rolemaintenance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/paths"
	"lazywolf/internal/wininstall"
	"lazywolf/internal/winlocal"
)

var errBackup = errors.New("备份未通过校验，未卸载。请检查磁盘空间和数据目录权限。")

// No interval with a publicly readable DACL, even on the first backup.
// The identity and any DPAPI blobs are copied as opaque, machine-bound files.
func privateDir(path string) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(p, &sa)
}

func protected(path string) bool {
	if wininstall.CheckObjectLinks(path, true, false, 1) != nil {
		return false
	}
	ok, _, err := paths.CheckRestricted(path)
	return ok && err == nil
}

func prepareBackup(folder string) bool {
	base := filepath.Dir(folder)
	if err := privateDir(base); err != nil && !errors.Is(err, os.ErrExist) {
		return false
	}
	return protected(base) && privateDir(folder) == nil && protected(folder)
}

type snapshot map[string]string

func (s snapshot) complete(r Role) bool {
	switch r {
	case Host:
		return s["state.json"] != "" && s["secrets.dpapi"] != ""
	case Relay:
		return s["relay.json"] != "" && s["identity/console-tls.crt"] != "" && s["identity/console-tls.key.dpapi"] != ""
	}
	return false
}

func copyOne(src, dest string) (string, error) {
	in, err := winlocal.OpenLocked(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), in)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return "", errBackup
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// A second walk of each tree catches late writes, omitted directories and
// file-set changes. No arbitrary external paths or symlinks are followed.
func scan(src, dest string, mkdir func(string) error) (snapshot, error) {
	out := snapshot{}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || !filepath.IsLocal(rel) || (!d.IsDir() && !d.Type().IsRegular()) {
			return errBackup
		}
		target := filepath.Join(dest, rel)
		key := filepath.ToSlash(rel)
		if d.IsDir() {
			f, e := winlocal.PinDirectory(p)
			if e != nil {
				return errBackup
			}
			f.Close()
			out[key] = ""
			if dest != "" {
				return mkdir(target)
			}
			return nil
		}
		if dest == "" {
			out[key], err = digest(p)
		} else {
			out[key], err = copyOne(p, target)
		}
		return err
	})
	return out, err
}

func (s snapshot) matches(dir string) bool {
	state, err := scan(dir, "", nil)
	return err == nil && maps.Equal(s, state)
}

// Publish the recovery manifest only after both DATA trees match. Interrupted
// attempts without a manifest are not valid recovery points.
func saveBackup(i Info, src, folder string, mkdir func(string) error) (snapshot, error) {
	dest := filepath.Join(folder, "DATA")
	files, err := scan(src, dest, mkdir)
	if err != nil || !files.complete(i.Role) || !files.matches(dest) || !files.matches(src) {
		return nil, errBackup
	}
	b, err := json.MarshalIndent(struct {
		Role    Role
		Version string
		SHA256  snapshot
	}{i.Role, i.Version, files}, "", "  ")
	if err != nil {
		return nil, errBackup
	}
	name := filepath.Join(folder, "manifest.json")
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errBackup
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return nil, errBackup
	}
	got, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(got, b) {
		return nil, errBackup
	}
	return files, nil
}

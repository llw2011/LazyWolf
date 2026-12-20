//go:build windows

package otawindows

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/winlocal"
)

func localPath(path string) bool { return winlocal.Valid(path) }

func openLocal(path string) (*os.File, error) {
	f, err := winlocal.OpenLocked(path)
	if err == winlocal.ErrUnsafe {
		return nil, errInvalid
	}
	return f, err
}

func cacheDir(create bool) (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "LazyWolfUpdates")
	if !localPath(dir) {
		return "", errInvalid
	}
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return "", err
		}
	}
	if !localPath(filepath.Join(dir, "payload")) {
		return "", errInvalid
	}
	return dir, nil
}

func newStage(exe string, managed bool) (*os.File, error) {
	if managed {
		return clientsvc.NewUpdateFile()
	}
	return os.CreateTemp(filepath.Dir(exe), ".lazywolf-update-*.exe")
}

// Check effective access, not the owner SID. Requesting DELETE access does
// not mark the file for deletion. Do not change its ACL or remove read-only.
func checkReplaceAccess(exe string) error {
	if !localPath(exe) {
		return errLocation
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return errLocation
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flags = windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION
	// The journal, verified image and recovery copy all need sibling files.
	const addFile = windows.FILE_WRITE_DATA // FILE_ADD_FILE on a directory
	parent, err := windows.CreateFile(dir, addFile, share, nil, windows.OPEN_EXISTING,
		flags|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return errLocation
	}
	defer windows.CloseHandle(parent)
	p, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return errLocation
	}
	h, err := windows.CreateFile(p, windows.DELETE|windows.FILE_READ_ATTRIBUTES, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		if reason := fileFailure(err); reason != nil {
			return reason
		}
		return errLocation
	}
	defer windows.CloseHandle(h)
	var attrs windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &attrs) != nil || attrs.NumberOfLinks != 1 ||
		attrs.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_READONLY) != 0 {
		return errLocation
	}
	return nil
}

// A pre-existing backup name must never be overwritten by a rename race.
func moveNew(from, to string) error {
	if !strings.EqualFold(filepath.Dir(from), filepath.Dir(to)) {
		return errInvalid
	}
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(src, dst, windows.MOVEFILE_WRITE_THROUGH)
}

// Both paths are in the installation directory. Windows' POSIX rename
// keeps the old mapped image alive until the UI, tray and helper exit.
// Never fall back to delete-then-move on an unsupported volume.
func replace(from, to string) error {
	if !strings.EqualFold(filepath.Dir(from), filepath.Dir(to)) {
		return errInvalid
	}
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	if windows.MoveFileEx(src, dst, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH) == nil {
		return nil
	}
	h, err := windows.CreateFile(src, windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	type renameInfo struct {
		Flags  uint32
		Root   windows.Handle
		Length uint32
		Name   [1]uint16
	}
	name, err := windows.UTF16FromString(to)
	if err != nil {
		return err
	}
	buf := make([]byte, int(unsafe.Sizeof(renameInfo{}))+2*len(name))
	info := (*renameInfo)(unsafe.Pointer(&buf[0]))
	info.Flags = windows.FILE_RENAME_REPLACE_IF_EXISTS | windows.FILE_RENAME_POSIX_SEMANTICS
	info.Length = uint32(2 * (len(name) - 1))
	copy(unsafe.Slice(&info.Name[0], len(name)), name)
	err = windows.SetFileInformationByHandle(h, windows.FileRenameInfoEx, &buf[0], uint32(len(buf)))
	if err != windows.ERROR_ACCESS_DENIED || !strings.EqualFold(filepath.Ext(to), ".exe") {
		return err
	}
	// NTFS won't unlink the last name of a mapped executable, even with
	// POSIX semantics. Use the existing, hash-bound rollback slot for the
	// second name. Once the rename succeeds each file has exactly one link.
	old, err := openLocal(to)
	if err != nil {
		return err
	}
	// Access denied can also mean read-only. Never create a second name
	// in that case: removing the alias may clear the original's attribute.
	infoOld, err := old.Stat()
	if err != nil {
		old.Close()
		return err
	}
	if infoOld.Mode().Perm()&0200 == 0 {
		old.Close()
		return windows.ERROR_WRITE_PROTECT
	}
	hash, err := digest(old)
	old.Close()
	if err != nil {
		return err
	}
	i := install{exe: to}
	retain := i.backup(hash)
	if err := i.checkFile(retain, hash, nil); err == nil {
		if err := os.Remove(retain); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Link(to, retain); err != nil {
		return err
	}
	err = windows.SetFileInformationByHandle(h, windows.FileRenameInfoEx, &buf[0], uint32(len(buf)))
	if err != nil {
		dropRetained(retain)
	}
	return err
}

func dropRetained(path string) {
	if os.Remove(path) == nil {
		return
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	h, err := windows.CreateFile(p, windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	flags := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS)
	_ = windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&flags)), 4)
}

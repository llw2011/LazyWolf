//go:build windows

// Package localupdate reads only the Windows release explicitly published
// by the home on this computer. It does not use a device or admin session.
package localupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"lazywolf/internal/localhostrole"
	"lazywolf/internal/ota"
	"lazywolf/internal/wininstall"
	"lazywolf/internal/winlocal"
)

var (
	ErrConfirm = errors.New("local update requires administrator approval")
	ErrHost    = errors.New("cannot verify local home")
)

func Check(ctx context.Context) (ota.Signed, error) {
	f, s, err := openPublished(ctx)
	if f != nil {
		f.Close()
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) && !windows.GetCurrentProcessToken().IsElevated() {
		err = ErrConfirm
	}
	return s, err
}

func Download(ctx context.Context, want ota.Signed, dir string, progress func(int64, int64)) (string, error) {
	f, s, err := openPublished(ctx)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if s != want {
		return "", ota.ErrInvalid
	}
	info, err := f.Stat()
	if err != nil {
		return "", ota.ErrUnavailable
	}
	p, err := ota.DownloadBundle(ctx, f, info.Size(), want, dir, progress)
	if err != nil {
		return "", err
	}
	// Never hold the pointer while copying. Stop or replacement must win.
	if err := stillPublished(ctx, f, s); err != nil {
		os.Remove(p)
		return "", err
	}
	return p, nil
}

func stillPublished(ctx context.Context, f *os.File, s ota.Signed) error {
	root, err := localhostrole.UpdateRoot(ctx)
	if err != nil || !strings.EqualFold(root, filepath.Dir(f.Name())) {
		return ota.ErrUnavailable
	}
	id, err := currentID(root)
	if err != nil {
		return err
	}
	if id != signatureID(s) {
		return ota.ErrUnavailable
	}
	return nil
}

func signatureID(s ota.Signed) string {
	d := sha256.Sum256([]byte(s.Signature))
	return hex.EncodeToString(d[:])
}

func parseID(raw []byte) (string, error) {
	id, stopped := strings.CutPrefix(string(raw), "!")
	if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
		return "", ota.ErrInvalid
	}
	if stopped {
		return "", ota.ErrNoUpdate
	}
	return id, nil
}

func currentID(dir string) (string, error) {
	// A read must not prevent the host's atomic replacement of .current.
	path := filepath.Join(dir, ota.Windows+".current")
	if err := wininstall.CheckObjectLinks(path, false, false, 1); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ota.ErrNoUpdate
		}
		return "", err
	}
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", ota.ErrInvalid
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return "", ota.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, 66))
	if err != nil {
		return "", err
	}
	return parseID(raw)
}

func openPublished(ctx context.Context) (*os.File, ota.Signed, error) {
	var empty ota.Signed
	dir, err := localhostrole.UpdateRoot(ctx)
	if err != nil {
		return nil, empty, ErrHost
	}
	for _, path := range []string{filepath.Dir(dir), dir} {
		if err := wininstall.CheckObjectLinks(path, true, false, 1); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, empty, ota.ErrNoUpdate
			}
			return nil, empty, err
		}
		lock, err := winlocal.PinDirectory(path)
		if err != nil {
			return nil, empty, err
		}
		defer lock.Close()
	}
	id, err := currentID(dir)
	if err != nil {
		return nil, empty, err
	}
	path := filepath.Join(dir, ota.Windows+"-"+id+".published")
	if err := wininstall.CheckObjectLinks(path, false, false, 1); err != nil {
		return nil, empty, err
	}
	f, err := winlocal.OpenLocked(path)
	if err != nil {
		return nil, empty, err
	}
	s, _, err := ota.Inspect(f, ota.Windows)
	if err != nil || s.Manifest.Rollback || signatureID(s) != id {
		f.Close()
		return nil, empty, ota.ErrInvalid
	}
	now, err := currentID(dir)
	if err != nil || id != now || ctx.Err() != nil {
		f.Close()
		return nil, empty, ota.ErrUnavailable
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, empty, err
	}
	return f, s, nil
}

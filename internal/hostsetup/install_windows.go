//go:build windows

package hostsetup

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"lazywolf/internal/localhostrole"
	"lazywolf/internal/winelevate"
	"lazywolf/internal/winlocal"
)

// SkipIfSilent prevents the installer from opening a second browser. Do not
// pass user-supplied flags, a destination, an invitation, or a relay address.
const hostArgs = "/ALLUSERS /ROLE=host /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /NOCLOSEAPPLICATIONS"

var ErrSource = errors.New("请把安装包保存到这台电脑的本地磁盘，再重新选择")

func Install(ctx context.Context, hwnd uintptr, intent localhostrole.State, selected string, notify Progress) error {
	if intent != localhostrole.Missing {
		return ErrChanged
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || !winlocal.Valid(filepath.Join(base, Filename)) {
		return ErrFile
	}
	prepare := func(out *os.File) error {
		if selected == "" {
			return download(ctx, out, notify)
		}
		// The offline chooser has exactly the same pin as the online path.
		// Never elevate a program directly out of Downloads.
		source, err := winlocal.OpenLocked(selected)
		if err != nil {
			return ErrSource
		}
		defer source.Close()
		return transfer(ctx, source, out, imageSize, func(Phase, int) {})
	}
	return stage(ctx, base, prepare, imageSize, imageSHA256, notify, func(path string) error {
		if localhostrole.Inspect(ctx) != intent {
			return ErrChanged
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		notify(Confirming, 100)
		code, err := winelevate.Run(hwnd, path, hostArgs, func() { notify(Installing, 100) })
		if errors.Is(err, context.Canceled) {
			return localhostrole.ErrCanceled
		}
		if err != nil || code != 0 {
			return ErrInstall
		}
		return nil
	})
}

// The random directory and read-only executable remain pinned until the real
// installer exits. Delete only this attempt's files, never a whole cache.
func stage(ctx context.Context, base string, prepare func(*os.File) error, size int64, digest string, notify Progress, launch func(string) error) error {
	dir, err := os.MkdirTemp(base, "LazyWolf-Host-")
	if err != nil {
		return ErrFile
	}
	defer os.Remove(dir)
	guard, err := winlocal.PinDirectory(dir)
	if err != nil {
		return ErrFile
	}
	defer guard.Close()
	path := filepath.Join(dir, Filename)
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrFile
	}
	defer os.Remove(path)
	err = prepare(out)
	closeErr := out.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return ErrFile
	}
	notify(Verifying, 100)
	image, err := winlocal.OpenLocked(path)
	if err != nil {
		return ErrVerify
	}
	defer image.Close()
	if !matches(image, size, digest) {
		return ErrVerify
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return launch(path)
}

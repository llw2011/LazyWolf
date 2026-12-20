package folderfs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// The service must not access network shares under the machine identity.
func localVolume(path string) bool {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || volume[1] != ':' {
		return false
	}
	p, err := windows.UTF16PtrFromString(volume + "\\")
	if err != nil {
		return false
	}
	switch windows.GetDriveType(p) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_RAMDISK:
		return localComponents(volume+"\\", path[len(volume):], false)
	}
	return false
}

// A local drive can still lead to another directory or a network share.
// Inspect parents first. Go reports junctions as non-directory ModeIrregular
// entries. EvalSymlinks alone can miss them. A configured root may not be
// redirected. Child symlinks still have to resolve inside the open root.
func localComponents(prefix, rel string, child bool) bool {
	for _, part := range strings.Split(rel, "\\") {
		if part == "" {
			continue
		}
		prefix = filepath.Join(prefix, part)
		info, err := os.Lstat(prefix)
		if err != nil {
			return errors.Is(err, os.ErrNotExist)
		}
		if !info.IsDir() && info.Mode()&os.ModeIrregular != 0 || !child && info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

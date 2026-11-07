// Package paths resolves and prepares LazyWolf's data directory.
//
// The default is %LOCALAPPDATA%\LazyWolf on Windows (a per-user, non-roaming
// location). Data is never placed next to the executable. On Windows the
// directory's DACL is tightened to the current user, SYSTEM and Administrators
// with inheritance removed.
package paths

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"lazywolf/internal/claimuri"
)

// AppDirName is the directory name under the per-user data root.
const AppDirName = "LazyWolf"

// Default returns the default data directory for the current user.
func Default() (string, error) {
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			return "", errors.New("LOCALAPPDATA is not set; pass -data <dir>")
		}
		return filepath.Join(base, AppDirName), nil
	}
	if base := os.Getenv("XDG_DATA_HOME"); base != "" {
		return filepath.Join(base, "lazywolf"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory; pass -data <dir>: %w", err)
	}
	return filepath.Join(home, ".local", "share", "lazywolf"), nil
}

// Resolve turns the -data flag value (empty = default) into an absolute,
// cleaned path and refuses locations inside the executable's directory.
// It does not touch the filesystem beyond locating the executable.
func Resolve(flagValue string) (string, error) {
	dir := strings.TrimSpace(flagValue)
	if claimuri.LooksLikeClaim(dir) {
		return "", errors.New("-data: " + claimuri.NotA("a directory"))
	}
	if dir == "" {
		d, err := Default()
		if err != nil {
			return "", err
		}
		dir = d
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("data dir %q: %w", dir, err)
	}
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		if within(abs, filepath.Dir(exe)) {
			return "", fmt.Errorf("data dir %q is inside the executable's directory; keep data out of the program folder (use the default or another -data)", abs)
		}
	}
	return abs, nil
}

// within reports whether path equals base or lies below it.
func within(path, base string) bool {
	path, base = filepath.Clean(path), filepath.Clean(base)
	if runtime.GOOS == "windows" {
		path, base = strings.ToLower(path), strings.ToLower(base)
	}
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// Ensure creates dir if missing and restricts its access (see Restrict).
func Ensure(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	if err := Restrict(dir); err != nil {
		return fmt.Errorf("restrict data dir %s: %w", dir, err)
	}
	return nil
}

// Exists reports whether dir exists and is a directory.
func Exists(dir string) bool {
	fi, err := os.Stat(dir)
	return err == nil && fi.IsDir()
}

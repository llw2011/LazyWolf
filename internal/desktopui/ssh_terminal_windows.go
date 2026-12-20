//go:build windows

package desktopui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

var errSSHIdentityFile = errors.New("请选择可用的本机私钥文件")

// The Windows optional component lives under System32. The standalone
// installer uses Program Files. Both roots come from Windows, never PATH,
// environment overrides, the working directory or a server response.
func trustedOpenSSHRoot(systemDir, programFiles string) (string, error) {
	for _, root := range []string{systemDir, programFiles} {
		if validTerminalPath(root) && plainTerminalFile(filepath.Join(root, openSSHClient)) {
			return root, nil
		}
	}
	return "", errors.New("未找到 OpenSSH，请安装客户端或复制地址使用其他终端")
}

// sshTerminalCommand references a user-selected identity without
// opening or copying it. Empty uses OpenSSH's normal identities and agent.
// Host-key trust and SSH configuration remain OpenSSH's responsibility.
func sshTerminalCommand(systemDir, sshRoot, address, username, identityFile string) (file, args string, err error) {
	if !validTerminalPath(systemDir) || !validTerminalPath(sshRoot) {
		return "", "", errors.New("invalid system client directory")
	}
	sshFile, sshArgs, err := launchTarget("ssh", address, username)
	if err != nil {
		return "", "", err
	}
	if identityFile != "" {
		if err := ValidateSSHIdentityFile(identityFile); err != nil {
			return "", "", err
		}
		sshArgs = `-i "` + identityFile + `" -o IdentitiesOnly=yes ` + sshArgs
	}
	// /D disables cmd AutoRun, /V:OFF disables delayed expansion, and /S
	// removes only the outer quote pair. The executable retains its own
	// quotes (including when the system directory contains spaces). /K
	// preserves the terminal and OpenSSH's original error output on exit.
	return filepath.Join(systemDir, "cmd.exe"),
		`/D /V:OFF /S /K ""` + filepath.Join(sshRoot, sshFile) + `" ` + sshArgs + `"`, nil
}

// ValidateSSHIdentityFile checks only path syntax and filesystem metadata. It
// never reads key bytes, parses a key, changes permissions, or persists a path.
// OpenSSH performs key loading and any passphrase prompt in its own terminal.
func ValidateSSHIdentityFile(path string) error {
	if !validTerminalPath(path) || !plainTerminalFile(path) {
		return errSSHIdentityFile
	}
	return nil
}

// Callers first validate the absolute path, before any filesystem access.
func plainTerminalFile(path string) bool {
	volume := filepath.VolumeName(path)
	root := volume + string(filepath.Separator)
	rootUTF16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return false
	}
	switch windows.GetDriveType(rootUTF16) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM, windows.DRIVE_RAMDISK:
	default:
		return false
	}
	// Walk from the drive root outward, rejecting each reparse point before
	// descending. A selected link/junction must not silently access a share.
	current := root
	for _, part := range strings.Split(path[len(root):], string(filepath.Separator)) {
		current = filepath.Join(current, part)
		name, err := windows.UTF16PtrFromString(current)
		if err != nil {
			return false
		}
		attrs, err := windows.GetFileAttributes(name)
		if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false
		}
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func validTerminalPath(path string) bool {
	volume := filepath.VolumeName(path)
	if !utf8.ValidString(path) || !filepath.IsAbs(path) || len(volume) != 2 || volume[1] != ':' ||
		!((volume[0] >= 'A' && volume[0] <= 'Z') || (volume[0] >= 'a' && volume[0] <= 'z')) ||
		filepath.Clean(path) != path || len(path) <= len(volume)+1 ||
		strings.ContainsAny(path, `"&|<>^%!()$*?`) || strings.ContainsFunc(path, unicode.IsControl) ||
		strings.Contains(path[len(volume):], ":") {
		return false
	}
	// $ is excluded as well as cmd metacharacters: IdentityFile permits
	// OpenSSH ${ENV} expansion. The path must remain the exact file chosen.
	for _, part := range strings.Split(path[len(volume)+1:], string(filepath.Separator)) {
		if !filepath.IsLocal(part) || strings.HasSuffix(part, " ") || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return true
}

//go:build windows

package desktopui

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSSHTerminalKeepsNativeErrorsVisible(t *testing.T) {
	for _, systemDir := range []string{`C:\Windows\System32`, `D:\Windows Test\System32`} {
		file, args, err := sshTerminalCommand(systemDir, systemDir, "127.0.0.1:11122", "root-user", "")
		want := `/D /V:OFF /S /K ""` + systemDir + `\OpenSSH\ssh.exe" -p 11122 root-user@127.0.0.1"`
		if err != nil || file != systemDir+`\cmd.exe` || args != want {
			t.Fatalf("terminal command = %q %q, %v; want %q", file, args, err, want)
		}
	}
}

func TestSSHTerminalFindsOnlyKnownInstallations(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "System32")
	standalone := filepath.Join(dir, "Program Files")
	install := func(base string) {
		t.Helper()
		exe := filepath.Join(base, openSSHClient)
		if err := os.MkdirAll(filepath.Dir(exe), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exe, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	install(dir)
	t.Setenv("PATH", filepath.Join(dir, "OpenSSH"))
	t.Setenv("ProgramFiles", dir)
	if _, err := trustedOpenSSHRoot(system, standalone); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatal("untrusted search path accepted or exposed")
	}
	install(standalone)
	root, err := trustedOpenSSHRoot(system, standalone)
	if err != nil || root != standalone {
		t.Fatal("standalone OpenSSH not found")
	}
	file, args, err := sshTerminalCommand(system, root, "127.0.0.1:11122", "user", "")
	if err != nil || file != filepath.Join(system, "cmd.exe") ||
		args != `/D /V:OFF /S /K ""`+filepath.Join(standalone, openSSHClient)+`" -p 11122 user@127.0.0.1"` {
		t.Fatal("standalone OpenSSH did not use the trusted shell or quoted path")
	}
	install(system)
	if root, err := trustedOpenSSHRoot(system, standalone); err != nil || root != system {
		t.Fatal("System32 must take precedence")
	}
}

func TestSSHTerminalRejectsShellExpansionAndUnvalidatedTargets(t *testing.T) {
	const system = `C:\Windows\System32`
	for _, systemDir := range []string{
		`System32`, `C:System32`, `\Windows\System32`, `\\host\Windows\System32`,
		`C:\Windows\..\System32`, `C:\Win%TEMP%\System32`, `C:\Win!TEMP!\System32`,
		`C:\Win&calc\System32`, `C:\Win|calc\System32`, `C:\Win<file\System32`,
		`C:\Win>file\System32`, `C:\Win^dows\System32`, `C:\Win(dows)\System32`,
		`C:\Win"dows\System32`, "C:\\Win\ndows\\System32", "C:\\Win\x00dows\\System32",
	} {
		if _, _, err := sshTerminalCommand(systemDir, system, "127.0.0.1:11122", "user", ""); err == nil {
			t.Errorf("accepted system directory %q", systemDir)
		}
		if _, _, err := sshTerminalCommand(system, systemDir, "127.0.0.1:11122", "user", ""); err == nil {
			t.Errorf("accepted OpenSSH directory %q", systemDir)
		}
	}
	for _, address := range []string{"127.0.0.1:0", "192.0.2.1:22", "127.0.0.1:22 & calc"} {
		if _, _, err := sshTerminalCommand(system, system, address, "user", ""); err == nil {
			t.Errorf("accepted address %q", address)
		}
	}
	for _, username := range []string{"user & calc", "%USERNAME%", "!USERNAME!", "user\nexit", "-oProxyCommand=calc"} {
		if _, _, err := sshTerminalCommand(system, system, "127.0.0.1:22", username, ""); err == nil {
			t.Errorf("accepted username %q", username)
		}
	}
}

func TestSSHTerminalSelectedIdentityIsOneLiteralArgument(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "中文 密钥目录")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(dir, "id ed25519")
	// This intentionally is not a key: the UI must inspect only metadata and
	// let OpenSSH read/validate the selected identity in its own terminal.
	if err := os.WriteFile(identity, []byte("not-key-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(identity)
	if err != nil {
		t.Fatal(err)
	}
	file, args, err := sshTerminalCommand(`C:\Windows\System32`, `C:\Windows\System32`, "127.0.0.1:11122", "administrator", identity)
	if err != nil {
		t.Fatal(err)
	}
	if file != `C:\Windows\System32\cmd.exe` {
		t.Fatal("terminal executable changed")
	}
	// /S removes the first and last outer quotes. Parse the remaining native
	// command with Windows' real argv parser, without executing a process.
	const prefix = `/D /V:OFF /S /K "`
	if !strings.HasPrefix(args, prefix) || !strings.HasSuffix(args, `"`) {
		t.Fatal("terminal no longer keeps native errors visible")
	}
	inner := args[len(prefix) : len(args)-1]
	argv, err := windows.DecomposeCommandLine(inner)
	want := []string{`C:\Windows\System32\OpenSSH\ssh.exe`, "-i", identity, "-o", "IdentitiesOnly=yes", "-p", "11122", "administrator@127.0.0.1"}
	if err != nil || !reflect.DeepEqual(argv, want) {
		t.Fatalf("identity argument did not round-trip: %v", err)
	}
	for _, prohibited := range []string{"StrictHostKeyChecking", "UserKnownHostsFile", "HostKeyAlias", "ProxyCommand", "PasswordAuthentication", "BatchMode"} {
		if strings.Contains(args, prohibited) {
			t.Fatalf("authentication or host trust was overridden: %s", prohibited)
		}
	}
	after, err := os.Stat(identity)
	if err != nil || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("identity file changed")
	}
}

func TestSSHTerminalDefaultIdentityPreservesExistingCommand(t *testing.T) {
	file, args, err := sshTerminalCommand(`C:\Windows\System32`, `C:\Windows\System32`, "127.0.0.1:11122", "user", "")
	if err != nil || file != `C:\Windows\System32\cmd.exe` || args != `/D /V:OFF /S /K ""C:\Windows\System32\OpenSSH\ssh.exe" -p 11122 user@127.0.0.1"` {
		t.Fatal("default identities or terminal behavior changed")
	}
}

func TestSSHIdentityPathRejectsExpansionAndAlternatePaths(t *testing.T) {
	for _, path := range []string{
		"", "id_ed25519", `C:id_ed25519`, `\id_ed25519`, `\\server\keys\id_ed25519`,
		`\\?\C:\keys\id_ed25519`, `\\.\C:\keys\id_ed25519`, `C:\keys\..\id_ed25519`,
		`C:\keys\id_ed25519:stream`, `C:\keys\id_ed25519::$DATA`, `C:\keys\NUL`,
		`C:\keys\id.`, `C:\keys\id `, `C:/keys/id`, `C:\keys\id*`, `C:\keys\id?`,
		`C:\keys\id" -o ProxyCommand=calc "`, `C:\keys\id&calc`, `C:\keys\id|calc`,
		`C:\keys\id>file`, `C:\keys\id<file`, `C:\keys\id^file`, `C:\keys\id(1)`,
		`C:\keys\%USERNAME%`, `C:\keys\!USERNAME!`, `C:\keys\${HOME}`, "C:\\keys\\id\r\ncalc", "C:\\keys\\id\x00",
	} {
		if validTerminalPath(path) {
			t.Errorf("unsafe identity path accepted: %q", path)
		}
	}
	for _, path := range []string{`C:\Keys\id_ed25519`, `D:\用户\私钥 文件`, `C:\Keys\id'work`} {
		if !validTerminalPath(path) {
			t.Error("literal local path refused")
		}
	}
}

func TestSSHIdentityFileRejectsMissingDirectoryAndLinks(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{dir, filepath.Join(dir, "private-marker-missing")} {
		err := ValidateSSHIdentityFile(path)
		if err == nil || strings.Contains(err.Error(), "private-marker") || strings.Contains(err.Error(), dir) {
			t.Fatal("invalid file accepted or path exposed in error")
		}
	}
	identity := filepath.Join(dir, "synthetic-identity")
	if err := os.WriteFile(identity, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSSHIdentityFile(identity); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dir, "linked-identity")
	if err := os.Symlink(identity, linked); err != nil {
		t.Skip("symlink creation is not enabled for this test account")
	}
	if err := ValidateSSHIdentityFile(linked); err == nil {
		t.Fatal("identity symlink accepted")
	}
	directoryLink := filepath.Join(dir, "linked-directory")
	if err := os.Symlink(dir, directoryLink); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSSHIdentityFile(filepath.Join(directoryLink, "synthetic-identity")); err == nil {
		t.Fatal("identity parent link accepted")
	}
}

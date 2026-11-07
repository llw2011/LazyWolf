//go:build windows

package firewall

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

const toolTimeout = 60 * time.Second

// Elevated reports whether this process runs elevated (Administrator).
func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func system32(exe string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", exe)
}

// run starts a hidden child (no console window) and returns its stdout.
func run(exe string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(oemText(out.Bytes()) + " " + oemText(errb.Bytes()))
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(exe), err, msg)
	}
	return out.Bytes(), nil
}

// oemText decodes console tool output in the OEM code page (netsh on a
// Chinese Windows writes GBK).
func oemText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	const cpOEM = 1
	n, err := windows.MultiByteToWideChar(cpOEM, 0, &b[0], int32(len(b)), nil, 0)
	if err != nil || n <= 0 {
		return string(b)
	}
	u := make([]uint16, n)
	if _, err := windows.MultiByteToWideChar(cpOEM, 0, &b[0], int32(len(b)), &u[0], n); err != nil {
		return string(b)
	}
	return string(utf16.Decode(u))
}

// Query reads LazyWolf's rules and the connected networks. It needs no
// elevation.
func Query() (Status, error) {
	ps := system32(`WindowsPowerShell\v1.0\powershell.exe`)
	out, err := run(ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", EncodedStatusScript())
	if err != nil {
		return Status{}, err
	}
	return ParseStatus(out)
}

func netsh(args []string) error {
	_, err := run(system32("netsh.exe"), args...)
	return err
}

// Install replaces the rules of s (only those exact names, each only for
// its protocol) with new ones, reads them back and checks them. On error
// it returns the rules installed so far.
func Install(s Spec) ([]Rule, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if !Elevated() {
		return nil, ErrNotElevated
	}
	st, err := Query()
	if err != nil {
		return nil, err
	}
	var done []Rule
	for _, w := range s.Wants() {
		name := w.Name()
		removed := false
		if len(st.Find(name)) > 0 {
			args, err := DeleteArgs(name)
			if err != nil {
				return done, err
			}
			if err := netsh(args); err != nil {
				return done, fmt.Errorf("remove the old rule %q (it may still be present): %w", name, err)
			}
			removed = true
		}
		if err := netsh(AddArgs(s, w)); err != nil {
			return done, AddError(name, removed, err)
		}
		now, err := Query()
		if err != nil {
			return done, fmt.Errorf("rule %q added, but reading it back failed: %w", name, err)
		}
		rs := now.Find(name)
		if len(rs) != 1 {
			return done, fmt.Errorf("rule %q added, but %d rules with that name are present", name, len(rs))
		}
		if bad := Check(rs[0], w, s, true); len(bad) > 0 {
			return done, fmt.Errorf("rule %q added, but it reads back different: %s", name, strings.Join(bad, "; "))
		}
		done = append(done, rs[0])
	}
	return done, nil
}

// Uninstall removes every rule with a LazyWolf rule name (both kinds, any
// port) and returns the names removed.
func Uninstall() ([]string, error) {
	if !Elevated() {
		return nil, ErrNotElevated
	}
	st, err := Query()
	if err != nil {
		return nil, err
	}
	var done []string
	for _, name := range st.Names() {
		args, err := DeleteArgs(name)
		if err != nil {
			return done, err
		}
		if err := netsh(args); err != nil {
			return done, fmt.Errorf("remove %q: %w", name, err)
		}
		done = append(done, name)
	}
	return done, nil
}

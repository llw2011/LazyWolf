//go:build windows

package rolemaintenance

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestRoleMaintenanceIdentity(t *testing.T) {
	dir := `C:\Program Files\LazyWolf`
	uninstall := `"C:\Program Files\LazyWolf\unins000.exe"`
	if !uninstallMatches(dir, uninstall) {
		t.Fatal("expected fixed Inno path")
	}
	for _, bad := range []string{uninstall + " /SILENT", `"C:\Program Files\LazyWolfRelay\unins000.exe"`, `"C:\Program Files\LazyWolf\..\LazyWolf\unins000.exe"`, "unins000.exe"} {
		if uninstallMatches(dir, bad) {
			t.Fatal("unexpected uninstall path")
		}
	}
	base := mgr.Config{ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, ServiceStartName: "LocalSystem",
		BinaryPathName: `"C:\Program Files\LazyWolf\lazywolf.exe" -windows-service LazyWolf run -console 127.0.0.1:7660 -data "C:\Program Files\LazyWolf\DATA" -wg-listen 0.0.0.0 -allow-lan`}
	relay := base
	relay.BinaryPathName = `"C:\Program Files\LazyWolfRelay\lazywolf-relay.exe" -windows-relay-service`
	if !Host.matches(dir, base) || !Relay.matches(dir+"Relay", relay) {
		t.Fatal("missing valid installer-owned roles")
	}
	for _, raw := range []string{relay.BinaryPathName, base.BinaryPathName + " -data other", strings.Replace(base.BinaryPathName, "DATA", "other", 1), strings.Replace(base.BinaryPathName, "127.0.0.1", "0.0.0.0", 1)} {
		other := base
		other.BinaryPathName = raw
		if Host.matches(dir, other) {
			t.Fatal("foreign registration accepted")
		}
	}
	relay.BinaryPathName += " -host x"
	if Relay.matches(dir+"Relay", relay) {
		t.Fatal("accepted extra arguments")
	}
	base.ServiceStartName = "LocalService"
	if Host.matches(dir, base) {
		t.Fatal("accepted a foreign account")
	}
}

func TestRoleMaintenanceNoUntrustedInputs(t *testing.T) {
	i := Info{Role: Host, Version: "0.1.66", Installed: true, Running: true, pid: 123, identity: "test"}
	c := i
	c.pid++
	if !i.CanRemove() || i.token() == c.token() {
		t.Fatal("confirmation did not bind running service")
	}
	c = i
	c.Role = Relay
	if i.token() == c.token() {
		t.Fatal("shared confirmation")
	}
	c = i
	c.Problem = "changed"
	if c.CanRemove() {
		t.Fatal("problem enabled removal")
	}
	if _, err := Remove(context.Background(), 0, c); !errors.Is(err, errChanged) {
		t.Fatal("invalid intent reached elevation")
	}
	good := []string{helperFlag, "Host", i.token(), "20261217-120000-" + strings.Repeat("a", 24)}
	if !validArgs(good) {
		t.Fatal("valid request rejected")
	}
	for idx, bad := range []string{"other", "LazyWolfClient", `..\injected`, good[3] + ".exe"} {
		a := append([]string{}, good...)
		a[idx] = bad
		if validArgs(a) {
			t.Fatal("invalid request accepted")
		}
		if code, handled := HandleHelper(a); handled != (idx > 0) || code == removed {
			t.Fatal("dispatcher accepted malformed command")
		}
	}
	if validArgs(append(good, "-console")) || validArgs(good[:3]) {
		t.Fatal("extra or missing input accepted")
	}
}

func TestRoleMaintenanceBusy(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		size := 24
		if v6 {
			size = 56
		}
		row := make([]byte, 4+size)
		binary.LittleEndian.PutUint32(row, 1)
		binary.LittleEndian.PutUint32(row[size:], 123)
		if noConnections(row, 123, v6) || !noConnections(row, 456, v6) || noConnections(row[:len(row)-1], 456, v6) || noConnections(nil, 123, v6) {
			t.Fatal("could not distinguish active and unknown connections")
		}
	}
	for _, s := range []string{`{"version":11,"devices":[]}`, `{"version":11,"devices":[{"status":"revoked"},{"status":"pending"}]}`} {
		if peerBlocker([]byte(s)) != 0 {
			t.Fatal("expected idle")
		}
	}
	for _, s := range []string{`{}`, `{"version":11}`, `{"version":11,"devices":[{}]}`, `{"version":11,"devices":[{"status":"active"}]}`} {
		if peerBlocker([]byte(s)) == 0 {
			t.Fatal("unverified or active host considered idle")
		}
	}
}

func TestRoleMaintenanceRecoveryPoint(t *testing.T) {
	for _, role := range []Role{Host, Relay} {
		t.Run(string(role), func(t *testing.T) {
			src, dest := t.TempDir(), t.TempDir()
			mkdir := func(p string) error { return os.Mkdir(p, 0700) }
			files := []string{"state.json", "secrets.dpapi", "updates/sample"}
			if role == Relay {
				files = []string{"relay.json", "identity/console-tls.key.dpapi", "identity/console-tls.crt"}
			}
			for _, name := range files {
				p := filepath.Join(src, name)
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("synthetic"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			i := Info{Role: role, Version: "1.2.3"}
			m, err := saveBackup(i, src, dest, mkdir)
			if err != nil || !m.matches(src) || !m.matches(filepath.Join(dest, "DATA")) {
				t.Fatal("backup not verified", err)
			}
			b, err := os.ReadFile(filepath.Join(dest, "manifest.json"))
			if err != nil || !strings.Contains(string(b), string(role)) || strings.Contains(string(b), "synthetic") {
				t.Fatal("incorrect manifest")
			}
			if _, err = saveBackup(i, src, dest, mkdir); err == nil {
				t.Fatal("overwrote an earlier recovery point")
			}
			p := filepath.Join(dest, "DATA", files[0])
			if err := os.WriteFile(p, []byte("tampered"), 0600); err != nil {
				t.Fatal(err)
			}
			if m.matches(filepath.Join(dest, "DATA")) || !m.matches(src) {
				t.Fatal("failed to detect tampering")
			}
			if err := os.Link(filepath.Join(src, files[0]), filepath.Join(src, "alias")); err != nil {
				t.Fatal(err)
			}
			if _, err = saveBackup(i, src, t.TempDir(), mkdir); err == nil {
				t.Fatal("followed multi-link file")
			}
		})
	}
}

func TestRoleMaintenanceTransaction(t *testing.T) {
	for _, tc := range []struct {
		name    string
		running bool
		fail    string
		code    int
		want    string
	}{
		{"busy", true, "stop", busy, "S"},
		{"swapped", true, "same", changed, "SCR"},
		{"disk", true, "backup", backupFailed, "SCBR"},
		{"corrupt", true, "intact", backupFailed, "SCBIR"},
		{"already stopped", false, "backup", backupFailed, "CB"},
		{"uninstall", true, "uninstall", uninstallFailed, "SCBICUR"},
		{"false success", true, "gone", verificationFailed, "SCBICUG"},
		{"ok", true, "", removed, "SCBICUGI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			order := ""
			test := func(key, phase string) func() bool { return func() bool { order += key; return tc.fail != phase } }
			r := removal{
				stop: func() int {
					order += "S"
					if tc.fail == "stop" {
						return busy
					}
					return 0
				},
				restore: test("R", "restore"), same: test("C", "same"), backup: test("B", "backup"), intact: test("I", "intact"),
				uninstall: test("U", "uninstall"), gone: test("G", "gone"),
			}
			if code := r.run(tc.running); code != tc.code || order != tc.want {
				t.Fatalf("got %d/%s want %d/%s", code, order, tc.code, tc.want)
			}
		})
	}
}

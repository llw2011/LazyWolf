//go:build windows

package localhostrole

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestRetainedRequiresRegisteredDirectory(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "DATA")
	stale := func() (string, error) { return data, nil }
	if got := dataState(dir, stale); got != Missing {
		t.Fatalf("registry entry without directory: %v", got)
	}
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		err  error
		want State
	}{
		{data, nil, Retained},
		{strings.ToLower(data) + `\`, nil, Retained},
		{data + ".bak", nil, Incomplete},
		{data + `\..\DATA`, nil, Incomplete},
		{"", nil, Incomplete},
		{"", registry.ErrNotExist, Incomplete},
		{"", registry.ErrUnexpectedType, Incomplete},
		{"", windows.ERROR_ACCESS_DENIED, Unavailable},
	} {
		got := dataState(dir, func() (string, error) { return tc.path, tc.err })
		if got != tc.want {
			t.Fatalf("registered %q, error %v: got %v, want %v", tc.path, tc.err, got, tc.want)
		}
	}
	other := t.TempDir()
	file := filepath.Join(other, "DATA")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got := dataState(other, func() (string, error) { return file, nil }); got != Incomplete {
		t.Fatal("a file must not be treated as retained settings")
	}
}

func TestPreflightOnlyChecksDefaultUDPWhenNew(t *testing.T) {
	type status uint8
	const (
		skip status = iota
		free
		busy
		unknown
	)
	for _, tc := range []struct {
		next     State
		tcp, udp status
		want     State
	}{
		{Missing, free, free, Missing},
		{Missing, free, busy, UDPBusy},
		{Missing, free, unknown, Unavailable},
		{Missing, busy, skip, PortBusy},
		{Missing, unknown, skip, Unavailable},
		{Retained, free, skip, Retained},
		{Retained, busy, skip, PortBusy},
		{Stopped, free, skip, Stopped},
		{Incomplete, skip, skip, Incomplete},
		{Unavailable, skip, skip, Unavailable},
	} {
		var tcp, udp status
		got := checkPorts(tc.next, func(port uint16) (bool, bool) {
			if port != 7660 || tc.tcp == skip {
				t.Fatalf("unexpected TCP check on %d", port)
			}
			tcp = tc.tcp
			return tc.tcp == free, tc.tcp != unknown
		}, func(port uint16) (bool, bool) {
			if port != 51888 || tc.udp == skip {
				t.Fatalf("unexpected UDP check on %d", port)
			}
			udp = tc.udp
			return tc.udp == free, tc.udp != unknown
		})
		if got != tc.want || tcp != tc.tcp || udp != tc.udp {
			t.Fatalf("preflight %+v: state %v, tcp %d, udp %d", tc, got, tcp, udp)
		}
	}
}

func TestOnlyLocalSetupService(t *testing.T) {
	if ConsoleURL != "https://127.0.0.1:7660/" {
		t.Fatal("unexpected management URL")
	}
	const exe = `C:\Program Files\LazyWolf\lazywolf.exe`
	cmd := windows.ComposeCommandLine([]string{
		exe, "-windows-service", "LazyWolf", "run", "-console", "127.0.0.1:7660",
		"-data", `C:\Program Files\LazyWolf\DATA`, "-wg-listen", "0.0.0.0", "-allow-lan",
	})
	cfg := mgr.Config{ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, ServiceStartName: "LocalSystem", BinaryPathName: cmd}
	if !matchesHost(cfg, exe) {
		t.Fatal("wizard service not recognized")
	}
	for _, other := range []string{
		strings.Replace(cmd, exe, exe+".bak", 1),
		strings.Replace(cmd, "LazyWolf run", "LazyWolfClient run", 1),
		strings.Replace(cmd, "127.0.0.1", "0.0.0.0", 1),
		strings.Replace(cmd, "7660", "7760", 1),
		strings.Replace(cmd, "-console", "-console-host", 1),
		cmd + " -console=127.0.0.1:7660",
		cmd + " --console=example.invalid:7660",
		cmd + " -insecure-http",
		strings.TrimSuffix(cmd, " -allow-lan"),
		cmd + " --allow-lan=false",
		cmd + " -windows-service Other",
	} {
		changed := cfg
		changed.BinaryPathName = other
		if matchesHost(changed, exe) {
			t.Fatalf("accepted foreign command %q", other)
		}
	}
	changed := cfg
	changed.ServiceType = windows.SERVICE_WIN32_SHARE_PROCESS
	if matchesHost(changed, exe) {
		t.Fatal("accepted shared process")
	}
	cfg.ServiceStartName = "LocalService"
	if matchesHost(cfg, exe) {
		t.Fatal("accepted different service account")
	}
}

func TestStateRequiresConsoleOwnership(t *testing.T) {
	owns := func(pid uint32, tcp, udp []uint16) bool {
		return pid == 31 && len(tcp) == 1 && tcp[0] == 7660 && len(udp) == 0
	}
	for _, tc := range []struct {
		state svc.State
		pid   uint32
		mode  uint32
		want  State
	}{
		{svc.Stopped, 0, windows.SERVICE_AUTO_START, Stopped},
		{svc.Stopped, 31, windows.SERVICE_AUTO_START, Unavailable},
		{svc.Stopped, 0, windows.SERVICE_DISABLED, Unavailable},
		{svc.Paused, 31, windows.SERVICE_AUTO_START, Unavailable},
		{svc.StartPending, 0, windows.SERVICE_AUTO_START, Starting},
		{svc.StopPending, 31, windows.SERVICE_AUTO_START, Starting},
		{svc.Running, 31, windows.SERVICE_AUTO_START, Running},
		{svc.Running, 32, windows.SERVICE_AUTO_START, Incomplete},
		{svc.Running, 0, windows.SERVICE_AUTO_START, Incomplete},
	} {
		st := svc.Status{State: tc.state, ProcessId: tc.pid}
		if got := classify(st, tc.mode, func(s State) State { return s }, owns); got != tc.want {
			t.Fatalf("classify(%+v) = %v", tc, got)
		}
	}
	if classify(svc.Status{State: svc.Stopped}, windows.SERVICE_AUTO_START, func(State) State { return PortBusy }, owns) != PortBusy {
		t.Fatal("occupied port must prevent startup")
	}
}

func TestReadyWaitsOnlyOnTransitions(t *testing.T) {
	for _, final := range []State{Running, Stopped, Unavailable, Incomplete, Missing, PortBusy, Retained, UDPBusy} {
		events := 0
		err := waitReady(t.Context(), func() State {
			if events == 0 {
				return Starting
			}
			return final
		}, func() error {
			events++
			return nil
		})
		if events != 1 || (err == nil) != (final == Running) {
			t.Fatalf("final %v: %d waits, %v", final, events, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := waitReady(ctx, func() State { return Starting }, func() error { cancel(); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}

func TestElevatedStartIsFixedAndCancellationIsDistinct(t *testing.T) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		code uint32
		err  error
		want error
	}{
		{0, nil, nil},
		{uint32(windows.ERROR_SERVICE_ALREADY_RUNNING), nil, nil},
		{0, context.Canceled, ErrCanceled},
		{1, nil, errNotReady},
	} {
		got := startElevated(t.Context(), 42, func(hwnd uintptr, path, args string, _ func()) (uint32, error) {
			if hwnd != 42 || path != filepath.Join(system, "sc.exe") || args != "start LazyWolf" {
				t.Fatal("unexpected elevation command")
			}
			return tc.code, tc.err
		})
		if !errors.Is(got, tc.want) {
			t.Fatalf("result %v, want %v", got, tc.want)
		}
	}
}

//go:build windows

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// No SCM handles, executable launches, account changes or real service data.
type testRegistration struct {
	cfg               mgr.Config
	status            svc.Status
	stops, deletes    int
	queryErr, stopErr error
}

func (s *testRegistration) Config() (mgr.Config, error) { return s.cfg, nil }
func (s *testRegistration) Query() (svc.Status, error)  { return s.status, s.queryErr }
func (s *testRegistration) Control(cmd svc.Cmd) (svc.Status, error) {
	if cmd != svc.Stop {
		panic("unexpected service control")
	}
	s.stops++
	return s.status, s.stopErr
}
func (s *testRegistration) Delete() error {
	s.deletes++
	return nil
}

func serverFixture(t *testing.T) (*testRegistration, string) {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "懒狼 service.exe")
	if err := os.WriteFile(exe, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	c := mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, ServiceStartName: "LocalSystem",
		BinaryPathName: windows.ComposeCommandLine([]string{exe, "-windows-service", defaultServiceName, "run",
			"-console", "127.0.0.1:17760", "-data", "D:\\Custom data\\", "-allow-lan"}),
	}
	return &testRegistration{cfg: c, status: svc.Status{State: svc.Stopped}}, exe
}

func TestServerServiceCheckNeverWritesOrTakesOver(t *testing.T) {
	s, exe := serverFixture(t)
	absent := filepath.Join(filepath.Dir(exe), "not-created", "lazywolf.exe")
	if code, err := serverCheckResult(nil, windows.ERROR_SERVICE_DOES_NOT_EXIST, defaultServiceName, absent); err != nil || code != 0 {
		t.Fatal("fresh destination blocked", code, err)
	}
	if _, err := os.Stat(filepath.Dir(absent)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("probe created a directory", err)
	}
	for _, err := range []error{windows.ERROR_ACCESS_DENIED, windows.ERROR_SERVICE_MARKED_FOR_DELETE} {
		if code, got := serverCheckResult(nil, err, defaultServiceName, exe); got == nil || code != 1 {
			t.Fatal("failed query reported as absent", code, got)
		}
	}
	if data := dataDirFromImagePath(s.cfg.BinaryPathName); data != "D:\\Custom data\\" {
		t.Fatal("custom data path lost", data)
	}
	for _, st := range []svc.State{svc.Stopped, svc.Running, svc.StartPending, svc.StopPending, svc.Paused} {
		s.status.State = st
		want := 11
		if st == svc.Stopped {
			want = 10
		}
		if code, err := serverCheckResult(s, nil, defaultServiceName, exe); err != nil || code != want {
			t.Fatalf("status=%v got %d %v", st, code, err)
		}
	}
	if s.stops != 0 || s.deletes != 0 {
		t.Fatal("read-only check changed the registration")
	}
}

func TestServerServiceCheckRejectsImpersonation(t *testing.T) {
	s, exe := serverFixture(t)
	valid := s.cfg
	for _, command := range []string{
		exe + " -windows-service LazyWolf run",
		"\"" + exe + ".other.exe\" -windows-service LazyWolf run",
		"\"C:\\other.exe\" -windows-service LazyWolf run -data \"" + exe + "\"",
		"\"" + exe + "\" run",
		"\"" + exe + "\" -windows-service Other run",
		"\"" + exe + "\" -windows-service LazyWolf doctor",
		valid.BinaryPathName + " -windows-service Other",
	} {
		s.cfg.BinaryPathName = command
		if code, err := serverCheckResult(s, nil, defaultServiceName, exe); code != 12 || !errors.Is(err, errForeignService) {
			t.Fatal("foreign service accepted", code, err)
		}
	}
	s.cfg = valid
	s.cfg.ServiceStartName = "LocalService"
	if matchesServerService(s.cfg, defaultServiceName, exe) {
		t.Fatal("wrong service account accepted")
	}
	s.cfg = valid
	s.cfg.ServiceType = windows.SERVICE_WIN32_SHARE_PROCESS
	if matchesServerService(s.cfg, defaultServiceName, exe) {
		t.Fatal("wrong service type accepted")
	}
	if err := os.Link(exe, filepath.Join(filepath.Dir(exe), "linked.exe")); err != nil {
		t.Fatal(err)
	}
	if matchesServerService(valid, defaultServiceName, exe) {
		t.Fatal("hard-linked service image accepted")
	}
}

func TestServiceTargetIsReadOnlyAndAbsolute(t *testing.T) {
	for _, args := range [][]string{
		{"check", "-target", "relative.exe"},
		{"check", "-target", "C:\\apps\\..\\lazywolf.exe"},
		{"check", "-target", "C:\\apps\\lazywolf.exe:payload.exe"},
		{"check", "-target", "\\\\machine\\share\\lazywolf.exe"},
		{"uninstall", "-target", "C:\\foreign\\lazywolf.exe"},
		{"uninstall", "-name", " "},
		{"uninstall", "other"},
	} {
		if code := cmdServiceIO(args, io.Discard, io.Discard); code != 2 {
			t.Fatal("unsafe argument accepted", args, code)
		}
	}
}

func TestServerUninstallConfirmsIdentityAndStopBeforeDelete(t *testing.T) {
	for _, tc := range []struct {
		name               string
		wantStops, deletes int
		wantWait           bool
	}{
		{"stopped", 0, 1, false}, {"running", 1, 1, true}, {"pending", 0, 1, true},
		{"foreign", 0, 0, false}, {"different process", 0, 0, false}, {"query error", 0, 0, false},
		{"stop error", 1, 0, false}, {"timeout", 1, 0, false}, {"reconfigured", 1, 0, false},
		{"cannot hold", 0, 0, false}, {"pid changed", 0, 0, false}, {"running without pid", 0, 0, false},
		{"pid changed during stop", 1, 0, false}, {"stop pending without pid", 1, 1, true},
		{"exit timeout", 1, 0, true}, {"exit failure", 1, 0, true},
		{"reconfigured during exit", 1, 0, true}, {"restarted during exit", 1, 0, true},
		{"stop raced", 1, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, exe := serverFixture(t)
			s.status = svc.Status{State: svc.Running, ProcessId: 123}
			switch tc.name {
			case "stopped":
				s.status = svc.Status{State: svc.Stopped}
			case "pending":
				s.status.State = svc.StopPending
			case "running without pid":
				s.status.ProcessId = 0
			case "foreign":
				s.cfg.BinaryPathName = strings.Replace(s.cfg.BinaryPathName, exe, "C:\\other.exe", 1)
			case "query error":
				s.queryErr = windows.ERROR_ACCESS_DENIED
			case "stop error":
				s.stopErr = windows.ERROR_ACCESS_DENIED
			case "stop raced":
				s.stopErr = windows.ERROR_SERVICE_NOT_ACTIVE
			}
			held, closed, waited := false, false, false
			hold := func(pid uint32) (*heldServerProcess, error) {
				if pid != 123 || held || s.stops != 0 || s.deletes != 0 {
					t.Fatal("unexpected process lookup")
				}
				image := exe
				switch tc.name {
				case "cannot hold":
					return nil, windows.ERROR_ACCESS_DENIED
				case "different process":
					image = "C:\\other.exe"
				case "pid changed":
					s.status.ProcessId++
				}
				held = true
				return &heldServerProcess{
					image: image,
					close: func() {
						if closed {
							t.Fatal("closed process handle twice")
						}
						closed = true
					},
					wait: func(deadline time.Time) error {
						if waited || closed || s.deletes != 0 || s.status.State != svc.Stopped || s.stops != tc.wantStops {
							t.Fatal("process wait out of order")
						}
						if left := time.Until(deadline); left <= 0 || left > serverChangeTimeout {
							t.Fatal("process wait has no bounded deadline", left)
						}
						waited = true
						switch tc.name {
						case "exit timeout":
							return os.ErrDeadlineExceeded
						case "exit failure":
							return windows.ERROR_ACCESS_DENIED
						case "reconfigured during exit":
							s.cfg.BinaryPathName = "C:\\other.exe"
						case "restarted during exit":
							s.status = svc.Status{State: svc.Running, ProcessId: 456}
						}
						return nil
					},
				}, nil
			}
			watch := func(step func() (bool, error)) error {
				if done, err := step(); done || err != nil {
					return err
				}
				if s.deletes != 0 {
					t.Fatal("deleted a live service")
				}
				if tc.name == "timeout" {
					return os.ErrDeadlineExceeded
				}
				if tc.name == "reconfigured" {
					s.cfg.BinaryPathName = "C:\\other.exe"
				}
				if tc.name == "pid changed during stop" || tc.name == "stop pending without pid" {
					s.status = svc.Status{State: svc.StopPending}
					if tc.name == "pid changed during stop" {
						s.status.ProcessId = 456
					}
					if done, err := step(); done || err != nil {
						return err
					}
				}
				s.status = svc.Status{State: svc.Stopped}
				_, err := step()
				return err
			}
			err := removeServerService(s, defaultServiceName, exe, hold, watch)
			if held != closed || waited != tc.wantWait {
				t.Fatalf("held=%t closed=%t waited=%t", held, closed, waited)
			}
			if tc.name == "exit timeout" && !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("process timeout not reported", err)
			}
			if (err == nil) != (tc.deletes == 1) || s.stops != tc.wantStops || s.deletes != tc.deletes {
				t.Fatalf("stops=%d deletes=%d err=%v", s.stops, s.deletes, err)
			}
		})
	}
}

func TestServerProcessWaitUsesHandleSignal(t *testing.T) {
	// A private event exercises the same wait without launching a process or
	// touching any service. The one-shot event starts unsignalled.
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(event)
	if err := waitServerSignal(event, time.Now().Add(time.Millisecond)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("unsignalled handle did not time out", err)
	}
	if err := windows.SetEvent(event); err != nil {
		t.Fatal(err)
	}
	if err := waitServerSignal(event, time.Now().Add(time.Second)); err != nil {
		t.Fatal("process exit signal ignored", err)
	}
	if err := waitServerSignal(event, time.Now().Add(-time.Second)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("expired budget accepted", err)
	}
}

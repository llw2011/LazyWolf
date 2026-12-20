//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func TestServerFailureBeforeConsoleReadyNeverReportsRunning(t *testing.T) {
	m := &windowsService{}
	changes := make(chan svc.Status, 4)
	_, code := m.execute(nil, changes, func(context.Context, chan<- struct{}, <-chan struct{}) int { return 1 })
	if code == 0 || len(changes) != 1 || (<-changes).State != svc.StartPending {
		t.Fatal("failed initialization was advertised as running")
	}
}

func TestServerOnlyReportsRunningAfterConsoleReady(t *testing.T) {
	requests := make(chan svc.ChangeRequest, 2)
	changes := make(chan svc.Status, 4)
	proceed := make(chan struct{})
	done := make(chan uint32, 1)
	go func() {
		m := &windowsService{}
		_, code := m.execute(requests, changes, func(ctx context.Context, ready chan<- struct{}, _ <-chan struct{}) int {
			<-proceed
			close(ready)
			<-ctx.Done()
			return 0
		})
		done <- code
	}()
	next := func(want svc.State) {
		t.Helper()
		select {
		case st := <-changes:
			if st.State != want {
				t.Fatalf("state %v, want %v", st.State, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing status notification")
		}
	}
	next(svc.StartPending)
	requests <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: svc.Status{State: svc.StartPending}}
	next(svc.StartPending)
	close(proceed)
	next(svc.Running)
	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	next(svc.StopPending)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatal("shutdown failed", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown timed out")
	}
}

func TestServiceDesktopChangesWakeConsoleWithoutBlockingSCM(t *testing.T) {
	requests := make(chan svc.ChangeRequest, 8)
	changes := make(chan svc.Status, 4)
	registered := make(chan (<-chan struct{}), 1)
	done := make(chan uint32, 1)
	go func() {
		m := &windowsService{}
		_, code := m.execute(requests, changes, func(ctx context.Context, ready chan<- struct{}, desktop <-chan struct{}) int {
			registered <- desktop
			close(ready)
			<-ctx.Done()
			return 0
		})
		done <- code
	}()
	defer func() {
		requests <- svc.ChangeRequest{Cmd: svc.Stop}
		select {
		case code := <-done:
			if code != 0 {
				t.Fatal("shutdown failed", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("pending desktop changes blocked shutdown")
		}
	}()
	var desktop <-chan struct{}
	select {
	case desktop = <-registered:
	case <-time.After(3 * time.Second):
		t.Fatal("console did not receive the desktop channel")
	}
	for _, event := range []uint32{
		windows.WTS_SESSION_LOGON, windows.WTS_REMOTE_CONNECT, windows.WTS_REMOTE_DISCONNECT,
		windows.WTS_CONSOLE_CONNECT, windows.WTS_CONSOLE_DISCONNECT, windows.WTS_SESSION_LOGOFF,
		windows.WTS_SESSION_UNLOCK, windows.WTS_SESSION_TERMINATE,
	} {
		requests <- svc.ChangeRequest{Cmd: svc.SessionChange, EventType: event}
		select {
		case <-desktop:
		case <-time.After(3 * time.Second):
			t.Fatalf("desktop change %d not delivered", event)
		}
	}
	// The console can be busy writing its previous snapshot during an RDP
	// reconnect. Further invalidations must not block the stop request.
	for i := 0; i < 3; i++ {
		requests <- svc.ChangeRequest{Cmd: svc.SessionChange, EventType: windows.WTS_REMOTE_CONNECT}
	}
}

func TestConsoleOwnerRequiresExactSocketAndProcess(t *testing.T) {
	own := listenRow("127.0.0.1", 7660, 42)
	for _, tc := range []struct {
		name string
		rows []portListener
		want bool
	}{
		{"ready", []portListener{own}, true},
		{"missing", nil, false},
		{"different owner", []portListener{listenRow("127.0.0.1", 7660, 43)}, false},
		{"different port", []portListener{listenRow("127.0.0.1", 7661, 42)}, false},
		{"different address", []portListener{listenRow("127.0.0.2", 7660, 42)}, false},
		{"ambiguous binding", []portListener{own, listenRow("0.0.0.0", 7660, 43)}, false},
		{"unexpected exposure", []portListener{listenRow("0.0.0.0", 7660, 42)}, false},
	} {
		if got := ownsConsole("127.0.0.1:7660", 42, portTables{tcp4: listenerTable{rows: tc.rows}}); got != tc.want {
			t.Error(tc.name, got)
		}
	}
}

type testServerStart struct {
	*testRegistration
	starts int
}

func (s *testServerStart) Start(...string) error {
	s.starts++
	s.status.State = svc.StartPending
	return nil
}

func TestInstallStartWaitsForReadyServiceAndListener(t *testing.T) {
	for _, scenario := range []string{"running", "early failure", "timeout", "wrong owner", "foreign listener"} {
		t.Run(scenario, func(t *testing.T) {
			reg, exe := serverFixture(t)
			s := &testServerStart{testRegistration: reg}
			addr := serverConsoleAddress(reg.cfg.BinaryPathName)
			if addr != "127.0.0.1:17760" {
				t.Fatal("wrong registered address", addr)
			}
			watch := func(step func() (bool, error)) error {
				if done, err := step(); done || err != nil || s.starts != 1 {
					t.Fatal("StartPending treated as finished", done, err)
				}
				s.status = svc.Status{State: svc.Running, ProcessId: 92}
				switch scenario {
				case "early failure":
					s.status = svc.Status{State: svc.Stopped, Win32ExitCode: 1}
				case "timeout":
					return os.ErrDeadlineExceeded
				case "wrong owner":
					s.cfg.BinaryPathName = "other.exe"
				}
				done, err := step()
				if !done && err == nil {
					t.Fatal("missed service state change")
				}
				return err
			}
			verify := func(st svc.Status, image, endpoint string) error {
				if st.ProcessId != 92 || image != exe || endpoint != addr || scenario == "foreign listener" {
					return errors.New("console not owned")
				}
				return nil
			}
			err := startServerService(s, defaultServiceName, exe, addr, watch, verify)
			if (err == nil) != (scenario == "running") || s.starts != 1 || s.stops != 0 || s.deletes != 0 {
				t.Fatal("unexpected startup result", err)
			}
		})
	}
}

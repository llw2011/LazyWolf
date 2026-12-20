//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Exit codes shared with the installer. A failed query is never "absent".
const (
	serviceAbsent  = 0
	serviceStopped = 10
	serviceActive  = 11
	serviceForeign = 12
)

var errForeignService = errors.New("service does not belong to this LazyWolf installation")

func serviceFailureCode(err error) int {
	if errors.Is(err, errForeignService) {
		return serviceForeign
	}
	return 1
}

func validServiceName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && !strings.ContainsAny(name, "\x00\r\n\\/\"%")
}

func validServiceTarget(exe string) bool {
	return filepath.IsAbs(exe) && len(filepath.VolumeName(exe)) == 2 &&
		filepath.Clean(exe) == exe && strings.EqualFold(filepath.Ext(exe), ".exe") &&
		!strings.ContainsAny(exe[2:], "\x00\r\n\"%:*?<>|")
}

// The configured image must actually exist at this exact local path. Never
// follow an alias, reparse point or hard link to claim a different install.
func serviceImageIsLocal(exe string) bool {
	if !validServiceTarget(exe) {
		return false
	}
	root, err := windows.UTF16PtrFromString(exe[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return false
	}
	p, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	return err == nil && n < uint32(len(buf)) &&
		strings.EqualFold(windows.UTF16ToString(buf[:n]), "\\\\?\\"+exe) &&
		windows.GetFileInformationByHandle(h, &info) == nil && info.NumberOfLinks == 1 &&
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) == 0
}

func matchesServerService(c mgr.Config, name, exe string) bool {
	if !validServiceName(name) || !validServiceTarget(exe) || c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS ||
		(c.ServiceStartName != "" && !strings.EqualFold(c.ServiceStartName, "LocalSystem")) {
		return false
	}
	// Use Windows quoting rules, not prefix or substring matching. The
	// registration marker is stable; user-chosen run flags are left alone.
	args, err := windows.DecomposeCommandLine(c.BinaryPathName)
	if err != nil || len(args) < 4 || !strings.EqualFold(args[0], exe) ||
		args[1] != "-windows-service" || !strings.EqualFold(args[2], name) || args[3] != "run" {
		return false
	}
	for _, arg := range args[4:] {
		if arg == "-windows-service" {
			return false
		}
	}
	return serviceImageIsLocal(exe)
}

// Keep this handle through verification, control and deletion. Do not
// reopen a service by name after deciding that it belongs to us.
func openServerService(name string, extra uint32) (*mgr.Service, error) {
	if !validServiceName(name) {
		return nil, errForeignService
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(manager)
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(manager, p, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG|extra)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: name, Handle: h}, nil
}

func openOwnedServer(name string, extra uint32) (*mgr.Service, mgr.Config, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, mgr.Config{}, err
	}
	s, err := openServerService(name, extra)
	if err != nil {
		return nil, mgr.Config{}, err
	}
	c, err := s.Config()
	if err == nil && !matchesServerService(c, name, exe) {
		err = errForeignService
	}
	if err != nil {
		s.Close()
		return nil, mgr.Config{}, err
	}
	return s, c, nil
}

type serverRegistration interface {
	Config() (mgr.Config, error)
	Query() (svc.Status, error)
	Control(svc.Cmd) (svc.Status, error)
	Delete() error
}

func ownedServerState(s serverRegistration, name, exe string) (svc.Status, error) {
	c, err := s.Config()
	if err != nil {
		return svc.Status{}, err
	}
	if !matchesServerService(c, name, exe) {
		return svc.Status{}, errForeignService
	}
	return s.Query()
}

func serverCheckResult(s serverRegistration, openErr error, name, exe string) (int, error) {
	if errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		// A fresh destination directory need not exist yet.
		return serviceAbsent, nil
	}
	if openErr != nil {
		return serviceFailureCode(openErr), openErr
	}
	st, err := ownedServerState(s, name, exe)
	if err != nil {
		return serviceFailureCode(err), err
	}
	if st.State != svc.Stopped || st.ProcessId != 0 {
		return serviceActive, nil
	}
	return serviceStopped, nil
}

func serviceCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", defaultServiceName, "Windows service name")
	exe := fs.String("target", "", "expected installed server executable (read-only)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || !validServiceName(*name) {
		return 2
	}
	if *exe == "" {
		var err error
		if *exe, err = os.Executable(); err != nil {
			return 1
		}
	}
	if !validServiceTarget(*exe) {
		fmt.Fprintln(stderr, "invalid service target")
		return 2
	}
	s, err := openServerService(*name, 0)
	if err == nil {
		defer s.Close()
	}
	code, err := serverCheckResult(s, err, *name, *exe)
	if err != nil {
		fmt.Fprintf(stderr, "check service: %v\n", err)
	} else {
		fmt.Fprintln(stdout, map[int]string{serviceAbsent: "absent", serviceStopped: "stopped", serviceActive: "active"}[code])
	}
	return code
}

func serverProcessImage(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	return serverImageFromHandle(h)
}

func serverImageFromHandle(h windows.Handle) (string, error) {
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func confirmServerProcess(st svc.Status, exe string, image func(uint32) (string, error)) error {
	if st.ProcessId == 0 {
		return errForeignService
	}
	active, err := image(st.ProcessId)
	if err != nil {
		return err
	}
	if !strings.EqualFold(active, exe) {
		return errForeignService
	}
	return nil
}

type watchServer func(func() (bool, error)) error

const serverChangeTimeout = 20 * time.Second

// The service reports STOPPED before the service dispatcher and process
// have returned. Keep a handle to the verified process, not just its PID.
type heldServerProcess struct {
	image string
	wait  func(time.Time) error
	close func()
}

func holdServerProcess(pid uint32) (*heldServerProcess, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return nil, err
	}
	image, err := serverImageFromHandle(h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &heldServerProcess{
		image: image,
		wait:  func(deadline time.Time) error { return waitServerSignal(h, deadline) },
		close: func() { windows.CloseHandle(h) },
	}, nil
}

// An ImagePath may have changed while an older process is still running.
// Confirm that process too before sending STOP. Every observed transition
// re-checks ownership on the original SCM handle, including before DELETE.
func removeServerService(s serverRegistration, name, exe string, hold func(uint32) (*heldServerProcess, error), watch watchServer) error {
	deadline := time.Now().Add(serverChangeTimeout)
	var process *heldServerProcess
	var pid uint32
	defer func() {
		if process != nil {
			process.close()
		}
	}()
	sent := false
	return watch(func() (bool, error) {
		st, err := ownedServerState(s, name, exe)
		if err != nil {
			return false, err
		}
		if process == nil && (st.State == svc.Running || st.State == svc.StopPending && st.ProcessId != 0) {
			pid = st.ProcessId
			if pid == 0 {
				return false, errForeignService
			}
			process, err = hold(pid)
			if err != nil {
				return false, err
			}
			if !strings.EqualFold(process.image, exe) {
				return false, errForeignService
			}
			// The registration or PID could have changed while opening it.
			st, err = ownedServerState(s, name, exe)
			if err != nil {
				return false, err
			}
			if st.State != svc.Running && st.State != svc.StopPending && st.State != svc.Stopped {
				return false, errForeignService
			}
		}
		if process != nil && (st.ProcessId != 0 || st.State == svc.Running) && st.ProcessId != pid {
			return false, errForeignService
		}
		switch st.State {
		case svc.Stopped:
			if st.ProcessId != 0 {
				return false, errForeignService
			}
			if process != nil {
				if err := process.wait(deadline); err != nil {
					return false, fmt.Errorf("wait for server process exit: %w", err)
				}
				st, err = ownedServerState(s, name, exe)
				if err != nil {
					return false, err
				}
				if st.State != svc.Stopped || st.ProcessId != 0 {
					return false, errForeignService
				}
			}
			return true, s.Delete()
		case svc.StartPending, svc.StopPending:
			return false, nil
		case svc.Running:
			if sent {
				return false, nil
			}
			sent = true
			if _, err = s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return false, err
			}
			return false, nil
		default:
			return false, fmt.Errorf("unexpected service state %d", st.State)
		}
	})
}

var serverServiceChanged = windows.NewCallback(func(_ uint32, event uintptr) uintptr {
	_ = windows.SetEvent(windows.Handle(event))
	return 0
})

func waitServerSignal(h windows.Handle, deadline time.Time) error {
	left := time.Until(deadline)
	if left <= 0 {
		return os.ErrDeadlineExceeded
	}
	result, err := windows.WaitForSingleObject(h, uint32((left+time.Millisecond-1)/time.Millisecond))
	if err != nil {
		return err
	}
	if result != windows.WAIT_OBJECT_0 {
		return os.ErrDeadlineExceeded
	}
	return nil
}

// Subscribe before the first query so even a synchronous stop wakes us.
func waitServerChange(s *mgr.Service) watchServer {
	return func(step func() (bool, error)) error {
		event, err := windows.CreateEvent(nil, 0, 0, nil)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(event)
		var sub uintptr
		if err := windows.SubscribeServiceChangeNotifications(s.Handle, windows.SC_EVENT_STATUS_CHANGE,
			serverServiceChanged, uintptr(event), &sub); err != nil {
			return err
		}
		defer windows.UnsubscribeServiceChangeNotifications(sub)
		deadline := time.Now().Add(serverChangeTimeout)
		for {
			if done, err := step(); done || err != nil {
				return err
			}
			if err := waitServerSignal(event, deadline); err != nil {
				return err
			}
		}
	}
}

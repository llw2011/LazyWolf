package main

import (
	"errors"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceMarker = "-windows-relay-service"

func platformCommand(args []string) (int, bool) {
	if len(args) == 0 {
		// Double-clicking the installed GUI opens its management window.
		// Standalone copies retain the original CLI behaviour.
		if _, err := verifiedPanelPath(); err == nil {
			return runPanel(), true
		}
		return 0, false
	}
	switch args[0] {
	case "manage":
		if len(args) == 1 || len(args) == 2 && args[1] == "-elevated" {
			return runPanel(), true
		}
		return 2, true
	case serviceMarker:
		if len(args) != 1 {
			return 2, true
		}
		isSCM, err := svc.IsWindowsService()
		if err != nil || !isSCM {
			return 1, true
		}
		if err := svc.Run(relayServiceName, relayHandler{}); err != nil {
			return 1, true
		}
		return 0, true
	case "service":
		if len(args) < 2 {
			return 2, true
		}
		return serviceCommand(args[1], args[2:]), true
	}
	return 0, false
}

// The only valid SCM image is our exact executable and one marker. In
// particular a service cannot select a data directory via ImagePath.
func matchesRelay(c mgr.Config, exe string) bool {
	if c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || !strings.EqualFold(c.ServiceStartName, "LocalSystem") {
		return false
	}
	argv, err := windows.DecomposeCommandLine(c.BinaryPathName)
	return err == nil && len(argv) == 2 && strings.EqualFold(argv[0], exe) && argv[1] == serviceMarker
}

func openRelay(access uint32) (*mgr.Service, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(scm)
	h, err := windows.OpenService(scm, windows.StringToUTF16Ptr(relayServiceName), access|windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: relayServiceName, Handle: h}, nil
}

func ownedStatus(s *mgr.Service, exe string) (svc.Status, error) {
	if !installationOK(exe, true) {
		return svc.Status{}, errUnowned
	}
	cfg, err := s.Config()
	if err != nil || !matchesRelay(cfg, exe) {
		return svc.Status{}, errUnowned
	}
	return s.Query()
}

// Keep this handle until a stopped service's process has actually exited.
// A newly reused PID must never be mistaken for an already verified image.
func holdRelay(pid uint32, exe string) (windows.Handle, error) {
	if pid == 0 {
		return 0, errUnowned
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return 0, err
	}
	out := make([]uint16, 32768)
	size := uint32(len(out))
	if windows.QueryFullProcessImageName(h, 0, &out[0], &size) != nil || !strings.EqualFold(windows.UTF16ToString(out[:size]), exe) {
		windows.CloseHandle(h)
		return 0, errUnowned
	}
	return h, nil
}

func runningPID(s *mgr.Service, exe string) (uint32, error) {
	st, err := ownedStatus(s, exe)
	if err != nil || st.State != svc.Running {
		return 0, errUnowned
	}
	h, err := holdRelay(st.ProcessId, exe)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	check, err := ownedStatus(s, exe)
	if err != nil || check.State != svc.Running || check.ProcessId != st.ProcessId {
		return 0, errUnowned
	}
	return st.ProcessId, nil
}

func ownedRelayServicePID() (uint32, error) {
	exe, err := verifiedPanelPath()
	if err != nil {
		return 0, err
	}
	s, err := openRelay(0)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	return runningPID(s, exe)
}

func serviceCommand(action string, args []string) int {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return unknownRelay
	}
	target, provided, ok := parseServiceArgs(action, args)
	if !ok {
		return invalidRelay
	}
	if action == "check" || action == "install" {
		if action == "install" {
			var err error
			target, err = verifiedPanelPath()
			if err != nil {
				return unknownRelay
			}
		}
		code, cfg := checkRelay(target, provided)
		if action == "check" || code != freshRelay && code != retainedRelay {
			return code
		}
		if !cfg.valid() {
			return invalidRelay
		}
		if code == freshRelay && saveNewSettings(relayData(target), cfg) != nil {
			return unknownRelay
		}
		return installRelay(target)
	}
	exe, err := verifiedPanelPath()
	if err != nil {
		return unknownRelay
	}
	var access uint32
	switch action {
	case "ready", "status":
		// SCM may still be reporting StartPending if the request raced
		// automatic startup. Wait for its event before opening the pipe.
		// Observing a stopped service must never start it.
		s, err := openRelay(0)
		if err != nil {
			return 1
		}
		defer s.Close()
		if waitRelayRunning(s, exe, false) != nil {
			return 1
		}
		// The pipe verifies the SCM process and handle owner before
		// requesting an invitation-free snapshot. Do not log the reply.
		state, err := relayAction("STATUS")
		if err != nil {
			return 1
		}
		if action == "ready" {
			return 0
		}
		return statusCode(state)
	case "start":
		access = windows.SERVICE_START
	case "stop":
		access = windows.SERVICE_STOP
	case "uninstall":
		access = windows.SERVICE_STOP | windows.DELETE
	default:
		return 2
	}
	s, err := openRelay(access)
	if action == "uninstall" && errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return 0
	}
	if err != nil {
		return unknownRelay
	}
	defer s.Close()
	if action == "start" {
		cfg, err := readSettings(relayData(exe))
		if err != nil || !cfg.valid() {
			return unknownRelay
		}
		if !cfg.available() {
			return portConflict
		}
		if waitRelayRunning(s, exe, true) != nil {
			return 1
		}
		return 0
	}
	if stopRelay(s, exe, action == "uninstall") != nil {
		return 1
	}
	return 0
}

func statusCode(state panelState) int {
	switch {
	case state.Address == "":
		return 1
	case state.Online && state.Paired:
		return 22
	case state.Paired:
		return 21
	case state.Expires > 0:
		return 23
	default:
		return 20
	}
}

func checkRelay(exe string, provided serviceSettings) (int, serviceSettings) {
	var empty serviceSettings
	if !installationOK(exe, false) {
		return unknownRelay, empty
	}
	saved, err := readSettings(relayData(exe))
	if err != nil {
		return unknownRelay, empty
	}
	code, cfg := freshRelay, provided
	if saved.Host != "" {
		if provided.Host != "" && saved != provided {
			return invalidRelay, empty
		}
		code, cfg = retainedRelay, saved
	}
	s, err := openRelay(0)
	if err == nil {
		defer s.Close()
		st, err := ownedStatus(s, exe)
		if err != nil || saved.Host == "" {
			return unknownRelay, empty
		}
		if st.State == svc.Running {
			if _, err := runningPID(s, exe); err != nil {
				return unknownRelay, empty
			}
			return runningRelay, cfg
		}
		if st.State != svc.Stopped || st.ProcessId != 0 {
			return unknownRelay, empty
		}
		code = stoppedRelay
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return unknownRelay, empty
	}
	if cfg.Host != "" && !cfg.available() {
		return portConflict, empty
	}
	return code, cfg
}

func installRelay(exe string) int {
	scm, err := mgr.Connect()
	if err != nil {
		return 1
	}
	defer scm.Disconnect()
	if !installationOK(exe, true) {
		return unknownRelay
	}
	s, err := scm.CreateService(relayServiceName, exe, mgr.Config{
		DisplayName: "懒狼 · 独立中继",
		Description: "让已配对的家庭主机主动连接，只转发加密的设备连接。",
		StartType:   mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal,
	}, serviceMarker)
	if err != nil {
		return 1
	}
	defer s.Close()
	err = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 86400)
	if err != nil {
		_ = s.Delete()
		return 1
	}
	if waitRelayRunning(s, exe, true) != nil {
		return 1
	}
	return 0
}

var relayStateChanged = windows.NewCallback(func(_ uint32, handle uintptr) uintptr {
	_ = windows.SetEvent(windows.Handle(handle))
	return 0
})

func waitUntil(h windows.Handle, deadline time.Time) error {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return os.ErrDeadlineExceeded
	}
	result, err := windows.WaitForSingleObject(h, uint32((remaining+time.Millisecond-1)/time.Millisecond))
	if err != nil {
		return err
	}
	if result != windows.WAIT_OBJECT_0 {
		return os.ErrDeadlineExceeded
	}
	return nil
}

// Arm the Windows notification before starting or stopping, then check
// ownership after each transition. No polling or speculative process kills.
func changeRelay(s *mgr.Service, step func(time.Time) (bool, error)) error {
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	var subscription uintptr
	if err := windows.SubscribeServiceChangeNotifications(s.Handle, windows.SC_EVENT_STATUS_CHANGE, relayStateChanged, uintptr(event), &subscription); err != nil {
		return err
	}
	defer windows.UnsubscribeServiceChangeNotifications(subscription)
	deadline := time.Now().Add(20 * time.Second)
	for {
		if done, err := step(deadline); done || err != nil {
			return err
		}
		if err := waitUntil(event, deadline); err != nil {
			return err
		}
	}
}

func waitRelayRunning(s *mgr.Service, exe string, start bool) error {
	return changeRelay(s, func(_ time.Time) (bool, error) {
		st, err := ownedStatus(s, exe)
		if err != nil {
			return false, err
		}
		if start {
			if st.State != svc.Stopped || st.ProcessId != 0 {
				return false, errUnowned
			}
			start = false
			if err := s.Start(); err != nil {
				return false, err
			}
			st, err = ownedStatus(s, exe)
			if err != nil {
				return false, err
			}
		}
		switch st.State {
		case svc.Running:
			_, err := runningPID(s, exe)
			return true, err
		case svc.StartPending:
			return false, nil
		default:
			return false, errUnowned
		}
	})
}

func stopRelay(s *mgr.Service, exe string, remove bool) error {
	var held windows.Handle
	var pid uint32
	defer func() {
		if held != 0 {
			windows.CloseHandle(held)
		}
	}()
	err := changeRelay(s, func(deadline time.Time) (bool, error) {
		st, err := ownedStatus(s, exe)
		if err != nil {
			return false, err
		}
		if st.State == svc.Stopped && st.ProcessId == 0 {
			if held != 0 {
				if err := waitUntil(held, deadline); err != nil {
					return false, err
				}
			}
			return true, nil
		}
		if held != 0 {
			if (st.State != svc.Running && st.State != svc.StopPending) || st.ProcessId != 0 && st.ProcessId != pid {
				return false, errUnowned
			}
			return false, nil
		}
		if st.State != svc.Running {
			return false, errUnowned
		}
		pid = st.ProcessId
		held, err = holdRelay(pid, exe)
		if err != nil {
			return false, err
		}
		check, err := ownedStatus(s, exe)
		if err != nil || check.State != svc.Running || check.ProcessId != pid {
			return false, errUnowned
		}
		_, err = s.Control(svc.Stop)
		return false, err
	})
	if err != nil {
		return err
	}
	last, err := ownedStatus(s, exe)
	if err != nil || last.State != svc.Stopped || last.ProcessId != 0 {
		return errUnowned
	}
	if remove {
		return s.Delete()
	}
	return nil
}

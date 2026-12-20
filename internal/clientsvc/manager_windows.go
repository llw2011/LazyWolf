//go:build windows

package clientsvc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	Name           = "LazyWolfClient"
	clientAccount  = "NT SERVICE\\" + Name
	clientMode     = "-client-service"
	controlTimeout = 30 * time.Second
	queryRights    = windows.SERVICE_QUERY_CONFIG | windows.SERVICE_QUERY_STATUS
	trayRights     = queryRights | windows.SERVICE_START | windows.SERVICE_STOP | windows.SYNCHRONIZE
)

func registrationConfig() mgr.Config {
	// Keep the service disabled until the access policy and recovery actions
	// have both been committed to SCM.
	return mgr.Config{
		DisplayName:      "LazyWolf Client",
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartDisabled,
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: clientAccount,
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}
}

func serviceSecurity(owner *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	if owner == nil || !owner.IsValid() {
		return nil, errors.New("invalid service controller SID")
	}
	_, _, kind, err := owner.LookupAccount("")
	if err != nil {
		return nil, fmt.Errorf("look up service controller: %w", err)
	}
	if kind != windows.SidTypeUser {
		return nil, errors.New("service controller must be a user")
	}
	return controllerDescriptor(owner)
}

func controllerDescriptor(owner *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	// The SCM object's owner must not grant implicit WRITE_DAC to a
	// non-elevated tray process. The installer user gets only tray rights.
	return windows.SecurityDescriptorFromString(fmt.Sprintf(
		"O:BAD:P(A;;0x%x;;;SY)(A;;0x%x;;;BA)(A;;0x%x;;;%s)",
		windows.SERVICE_ALL_ACCESS, windows.SERVICE_ALL_ACCESS, trayRights, owner.String()))
}

func validImage(exe string) bool {
	return filepath.IsAbs(exe) && len(filepath.VolumeName(exe)) == 2 &&
		filepath.Clean(exe) == exe && strings.EqualFold(filepath.Ext(exe), ".exe") &&
		!strings.ContainsAny(exe, "\"%\x00\r\n") && !strings.Contains(exe[2:], ":")
}

// Register creates but never starts the service. CreateService is exclusive:
// a name collision must never fall back to updating or deleting that service.
func Register(exe string, owner *windows.SID) error {
	if !validImage(exe) {
		return errors.New("invalid client service executable path")
	}
	sd, err := serviceSecurity(owner)
	if err != nil {
		return err
	}
	administrators, _, err := sd.Owner()
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		return err
	}
	m := mgr.Mgr{Handle: h}
	defer m.Disconnect()
	s, err := m.CreateService(Name, exe, registrationConfig(), clientMode)
	if err != nil {
		return fmt.Errorf("create %s: %w", Name, err)
	}
	defer s.Close()
	if err := windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, administrators, nil, acl, nil); err != nil {
		return errors.Join(fmt.Errorf("protect %s: %w", Name, err), s.Delete())
	}
	if err := configureRecovery(s); err != nil {
		return errors.Join(err, s.Delete())
	}
	if err := setStartType(s, mgr.StartAutomatic); err != nil {
		return errors.Join(err, s.Delete())
	}
	return nil
}

type recoverySettings interface {
	SetRecoveryActions([]mgr.RecoveryAction, uint32) error
	SetRecoveryActionsOnNonCrashFailures(bool) error
	RecoveryActions() ([]mgr.RecoveryAction, error)
	RecoveryActionsOnNonCrashFailures() (bool, error)
	ResetPeriod() (uint32, error)
	ResetRecoveryActions() error
}

func configureRecovery(s recoverySettings) error {
	// SCM repeats the last delay on persistent failures. A clean service
	// stop with exit code zero never invokes these actions.
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}
	const period = 86400
	if err := s.SetRecoveryActions(actions, period); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	return checkRecovery(s, actions, period)
}

func checkRecovery(s recoverySettings, actions []mgr.RecoveryAction, period uint32) error {
	got, err := s.RecoveryActions()
	if err != nil {
		return err
	}
	reset, err := s.ResetPeriod()
	if err != nil {
		return err
	}
	nonCrash, err := s.RecoveryActionsOnNonCrashFailures()
	if err != nil {
		return err
	}
	if !nonCrash || reset != period || !slices.Equal(got, actions) {
		return fmt.Errorf("%s recovery policy was not applied", Name)
	}
	return nil
}

func setStartType(s *mgr.Service, mode uint32) error {
	return windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, mode,
		windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil)
}

func matchesImage(c mgr.Config, exe string) bool {
	image, ok := strings.CutSuffix(c.BinaryPathName, " "+clientMode)
	return validImage(exe) && c.ServiceType == windows.SERVICE_WIN32_OWN_PROCESS &&
		c.SidType == windows.SERVICE_SID_TYPE_UNRESTRICTED &&
		strings.EqualFold(c.ServiceStartName, clientAccount) &&
		ok && strings.EqualFold(image, syscall.EscapeArg(exe))
}

// Open a single handle for identity verification and the requested operation.
// mgr.Connect/OpenService request full access, which a tray must never require.
func openManaged(exe string, extra uint32) (*mgr.Service, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(h)
	name, err := windows.UTF16PtrFromString(Name)
	if err != nil {
		return nil, err
	}
	sh, err := windows.OpenService(h, name, queryRights|extra)
	if err != nil {
		return nil, err
	}
	s := &mgr.Service{Name: Name, Handle: sh}
	c, err := s.Config()
	if err != nil {
		s.Close()
		return nil, err
	}
	if !matchesImage(c, exe) {
		s.Close()
		return nil, fmt.Errorf("%s belongs to a different installation", Name)
	}
	return s, nil
}

// Installed distinguishes absence from an inaccessible or unrelated service.
func Installed(exe string) (bool, error) {
	s, err := openManaged(exe, 0)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, s.Close()
}

func requireStopped(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Stopped {
		return fmt.Errorf("%s must be stopped first (state %d)", Name, st.State)
	}
	return nil
}

// Unregister never stops a running service or touches its files.
func Unregister(exe string) error {
	s, err := openManaged(exe, windows.DELETE|windows.SERVICE_CHANGE_CONFIG)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := requireStopped(s); err != nil {
		return err
	}
	c, err := s.Config()
	if err != nil {
		return err
	}
	// Close the race with starts from an already open tray handle.
	if err := setStartType(s, mgr.StartDisabled); err != nil {
		return err
	}
	if err := requireStopped(s); err != nil {
		return errors.Join(err, setStartType(s, c.StartType))
	}
	if err := s.Delete(); err != nil {
		return errors.Join(err, setStartType(s, c.StartType))
	}
	return nil
}

func openTray(extra uint32) (*mgr.Service, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return openManaged(exe, extra)
}

func Query() (svc.State, error) {
	st, err := queryStatus()
	return st.State, err
}

func queryStatus() (svc.Status, error) {
	s, err := openTray(0)
	if err != nil {
		return svc.Status{}, err
	}
	defer s.Close()
	return s.Query()
}

// Only the kernel event handle crosses the callback boundary. Register once
// before issuing controls so a fast start or stop cannot be missed.
var statusChanged = windows.NewCallback(func(_ uint32, event uintptr) uintptr {
	_ = windows.SetEvent(windows.Handle(event))
	return 0
})

type waitChange func() error

func withNotifications(s *mgr.Service, run func(waitChange) error) error {
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	var subscription uintptr
	if err := windows.SubscribeServiceChangeNotifications(s.Handle, windows.SC_EVENT_STATUS_CHANGE,
		statusChanged, uintptr(event), &subscription); err != nil {
		return fmt.Errorf("subscribe to %s state: %w", Name, err)
	}
	defer windows.UnsubscribeServiceChangeNotifications(subscription)
	deadline := time.Now().Add(controlTimeout)
	return run(func() error {
		left := time.Until(deadline)
		if left <= 0 {
			return os.ErrDeadlineExceeded
		}
		result, err := windows.WaitForSingleObject(event, uint32((left+time.Millisecond-1)/time.Millisecond))
		if err != nil {
			return err
		}
		if result == uint32(windows.WAIT_TIMEOUT) {
			return os.ErrDeadlineExceeded
		}
		if result != windows.WAIT_OBJECT_0 {
			return fmt.Errorf("unexpected %s notification result %d", Name, result)
		}
		return nil
	})
}

type serviceControl interface {
	Query() (svc.Status, error)
	Start(...string) error
	Control(svc.Cmd) (svc.Status, error)
}

// A target of zero means wait for either stable state. Status is read on
// entry and after notifications only. A pending stop may still be reported
// as running briefly after ControlService succeeds.
func waitState(s serviceControl, target svc.State, next waitChange) (svc.Status, error) {
	for {
		st, err := s.Query()
		if err != nil {
			return svc.Status{}, err
		}
		switch st.State {
		case svc.Stopped:
			if target == svc.Running {
				return st, exitError(st)
			}
			return st, nil
		case svc.Running:
			if target != svc.Stopped {
				return st, nil
			}
		case svc.StartPending, svc.StopPending:
		default:
			return st, fmt.Errorf("unexpected %s state %d", Name, st.State)
		}
		if err := next(); err != nil {
			return st, fmt.Errorf("wait for %s (last state %d): %w", Name, st.State, err)
		}
	}
}

func exitError(st svc.Status) error {
	return fmt.Errorf("%s stopped (Windows exit %d, service exit %d)", Name, st.Win32ExitCode, st.ServiceSpecificExitCode)
}

func Start() error   { return control(windows.SERVICE_START) }
func Stop() error    { return control(windows.SERVICE_STOP) }
func Restart() error { return control(windows.SERVICE_START | windows.SERVICE_STOP) }

func control(action uint32) error {
	s, err := openTray(action)
	if err != nil {
		return err
	}
	defer s.Close()
	return withNotifications(s, func(next waitChange) error {
		return changeState(s, action, next)
	})
}

func changeState(s serviceControl, action uint32, next waitChange) error {
	st, err := waitState(s, 0, next)
	if err != nil {
		return err
	}
	if action&windows.SERVICE_STOP != 0 && st.State == svc.Running {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
		st, err = waitState(s, svc.Stopped, next)
		if err != nil {
			return err
		}
		if st.Win32ExitCode != 0 || st.ServiceSpecificExitCode != 0 {
			return exitError(st)
		}
	}
	if action&windows.SERVICE_START != 0 && st.State == svc.Stopped {
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
		_, err = waitState(s, svc.Running, next)
	}
	return err
}

// Validate runs the preflight once under the actual virtual account. Temporarily
// suspend all failure actions so a failed preflight cannot schedule a normal
// start. Installation must keep the connection pending until this succeeds.
func Validate(exe string) error {
	s, err := openManaged(exe, windows.SERVICE_START|windows.SERVICE_CHANGE_CONFIG)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := requireStopped(s); err != nil {
		return err
	}
	return suspendRecovery(s, func() error {
		return withNotifications(s, func(next waitChange) error {
			return validateOnce(s, next)
		})
	})
}

func suspendRecovery(s recoverySettings, run func() error) (err error) {
	actions, err := s.RecoveryActions()
	if err != nil {
		return err
	}
	period, err := s.ResetPeriod()
	if err != nil {
		return err
	}
	if len(actions) == 0 {
		return fmt.Errorf("%s has no recovery actions", Name)
	}
	if err := s.ResetRecoveryActions(); err != nil {
		return err
	}
	defer func() {
		if restore := s.SetRecoveryActions(actions, period); restore != nil {
			err = errors.Join(err, fmt.Errorf("restore %s recovery: %w", Name, restore))
			return
		}
		err = errors.Join(err, checkRecovery(s, actions, period))
	}()
	return run()
}

func validateOnce(s serviceControl, next waitChange) error {
	if err := s.Start("validate"); err != nil {
		return err
	}
	st, err := waitState(s, svc.Stopped, next)
	if err != nil {
		return err
	}
	if st.Win32ExitCode != 0 || st.ServiceSpecificExitCode != 0 {
		return exitError(st)
	}
	return nil
}

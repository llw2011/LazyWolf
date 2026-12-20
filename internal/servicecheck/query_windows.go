package servicecheck

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Query opens exactly one local service, requesting only its current state.
func Query(name string) (string, error) {
	if !Known(name) {
		return "", windows.ERROR_INVALID_PARAMETER
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", err
	}
	defer windows.CloseServiceHandle(manager)
	id, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	handle, err := windows.OpenService(manager, id, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "not_installed", nil
	}
	if err != nil {
		return "", err
	}
	s := mgr.Service{Name: name, Handle: handle}
	defer s.Close()
	status, err := s.Query()
	if err != nil {
		return "", err
	}
	switch status.State {
	case svc.Running:
		return "running", nil
	case svc.Stopped:
		return "stopped", nil
	case svc.Paused:
		return "paused", nil
	case svc.StartPending, svc.StopPending, svc.ContinuePending, svc.PausePending:
		return "transition", nil
	}
	return "", windows.ERROR_INVALID_DATA
}

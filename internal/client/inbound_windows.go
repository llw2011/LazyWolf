//go:build windows

package client

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"lazywolf/internal/portowner"
)

const rdpTunnelPort = 3389

// Resolve a local override on each accepted RDP connection. Never modify a
// Windows setting, add a tunnel port, or redirect another service.
func inboundTarget(port uint16) (uint16, func() bool) {
	if port != rdpTunnelPort {
		return port, nil
	}
	return rdpTarget(configuredRDPPort(), termServicePID, portowner.OwnsLocalTCP)
}

func configuredRDPPort() uint16 {
	const path = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return rdpTunnelPort
	}
	defer k.Close()
	return rdpPortNumber(k.GetIntegerValue("PortNumber"))
}

func rdpPortNumber(value uint64, kind uint32, err error) uint16 {
	if err != nil || kind != registry.DWORD || value == 0 || value > 65535 {
		return rdpTunnelPort
	}
	return uint16(value)
}

func termServicePID() uint32 {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0
	}
	defer windows.CloseServiceHandle(h)
	name, _ := windows.UTF16PtrFromString("TermService")
	sh, err := windows.OpenService(h, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0
	}
	s := mgr.Service{Name: "TermService", Handle: sh}
	defer s.Close()
	st, err := s.Query()
	if err != nil || st.State != svc.Running {
		return 0
	}
	return st.ProcessId
}

// Keep the standard path usable without SCM access. An explicit nonstandard
// port must belong to the running Remote Desktop service both before dialing
// and before forwarding any bytes. Never fall back to an unrelated listener.
func rdpTarget(port uint16, running func() uint32, owns func(uint32, uint16) bool) (uint16, func() bool) {
	if port == rdpTunnelPort {
		return port, nil
	}
	pid := running()
	if pid == 0 || !owns(pid, port) {
		return 0, nil
	}
	return port, func() bool { return running() == pid && owns(pid, port) }
}

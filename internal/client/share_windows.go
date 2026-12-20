//go:build windows

package client

import (
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/portowner"
	"lazywolf/internal/store"
)

// DesktopShareSource never reads the machine tunnel's service credentials.
// Callers must compare the enrollment before sending a write and clear src.
func DesktopShareSource(dataDir, name string) (devicecatalog.ShareSource, EnrollmentID, error) {
	p, s, err := desktopCredentials(dataDir, name)
	if err != nil {
		return devicecatalog.ShareSource{}, EnrollmentID{}, err
	}
	defer s.Zero()
	src, err := devicecatalog.NewShareSource(p.ConsoleOrigin, p.APIPrefix, p.DeviceID, p.ConsoleSPKISHA256, p.ServerPublicKey, s.PresharedKey)
	if err != nil {
		return devicecatalog.ShareSource{}, EnrollmentID{}, err
	}
	return src, EnrollmentID{p.ConsoleOrigin, p.ConsoleSPKISHA256, p.DeviceID, p.ServerPublicKey}, nil
}

// ShareListener checks only a supported bridge destination in the local
// Windows listener table. It sends no probes and never enables a service.
// The returned local RDP port may differ from its fixed tunnel entry.
func ShareListener(port uint16) uint16 {
	if !store.IsBridgePort(port) {
		return 0
	}
	if port == rdpTunnelPort {
		local := configuredRDPPort()
		if portowner.OwnsLocalTCP(termServicePID(), local) {
			return local
		}
		return 0
	}
	if free, known := portowner.LocalTCPAvailable(port); known && !free {
		return port
	}
	return 0
}

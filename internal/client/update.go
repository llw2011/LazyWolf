package client

import (
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/ota"
)

// Only read the original user's enrollment, never the machine service vault.
// Callers must immediately defer s.Zero() after a successful read.
func desktopCredentials(dataDir, name string) (*Profile, *Secrets, error) {
	dir, err := Dir(dataDir, name)
	if err != nil {
		return nil, nil, err
	}
	p, err := Load(dataDir, name)
	if err != nil || p.CatalogVersion != devicecatalog.Version {
		return nil, nil, ErrProfile
	}
	s, err := LoadSecrets(dir)
	if err != nil {
		return nil, nil, err
	}
	if !s.HasPSK {
		s.Zero()
		return nil, nil, ErrProfile
	}
	return p, &s, nil
}

// DesktopUpdateSource derives a read-only credential from the selected
// enrollment. No live tunnel or access to the machine service vault is needed.
func DesktopUpdateSource(dataDir, name string) (ota.Source, error) {
	p, s, err := desktopCredentials(dataDir, name)
	if err != nil {
		return ota.Source{}, err
	}
	defer s.Zero()
	return ota.NewSource(p.ConsoleOrigin, p.APIPrefix, p.DeviceID, p.ConsoleSPKISHA256, p.ServerPublicKey, s.PresharedKey)
}

// EnrollmentID lets the desktop check that a request still refers to the
// device it displayed, even if another process reused a local profile name.
// It contains no credential and is never written to disk.
type EnrollmentID struct {
	origin, pin, device string
	server              keys.PublicKey
}

// DesktopPurposeSource derives a short-lived purpose credential. The caller
// must clear it after each operation. Purpose itself lives only on the server.
func DesktopPurposeSource(dataDir, name string) (devicecatalog.Source, EnrollmentID, error) {
	p, s, err := desktopCredentials(dataDir, name)
	if err != nil {
		return devicecatalog.Source{}, EnrollmentID{}, err
	}
	defer s.Zero()
	src, err := devicecatalog.NewPurposeSource(p.ConsoleOrigin, p.APIPrefix, p.DeviceID, p.ConsoleSPKISHA256, p.ServerPublicKey, s.PresharedKey)
	if err != nil {
		return devicecatalog.Source{}, EnrollmentID{}, err
	}
	return src, EnrollmentID{p.ConsoleOrigin, p.ConsoleSPKISHA256, p.DeviceID, p.ServerPublicKey}, nil
}

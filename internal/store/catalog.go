package store

import (
	"crypto/subtle"
	"errors"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
)

var (
	// ErrCatalogUnauthorized deliberately does not distinguish missing, revoked,
	// inconsistent or incorrectly authenticated devices.
	ErrCatalogUnauthorized = errors.New("device catalog: unauthorized")
	ErrCatalogTooLarge     = errors.New("device catalog: too many services")
)

// DeviceCatalog authenticates the read-only device credential and selects the
// current grants under one read lock. No target addresses or secret material
// leave the store. A revoked device cannot authenticate a later snapshot.
func (s *Store) DeviceCatalog(deviceID string, token [32]byte) ([]devicecatalog.Service, error) {
	defer clear(token[:])
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stateUncertain || !devicecatalog.ValidDeviceID(deviceID) {
		return nil, ErrCatalogUnauthorized
	}
	i := s.st.deviceIndex(deviceID)
	if i < 0 || s.st.Devices[i].Status != StatusActive || s.broken[deviceID] {
		return nil, ErrCatalogUnauthorized
	}
	psk, ok := s.sec.psks[deviceID]
	defer psk.Zero()
	if !ok || psk.IsZero() {
		return nil, ErrCatalogUnauthorized
	}
	server, err := keys.ParsePublicKey(s.st.ServerPublicKey)
	if err != nil {
		return nil, ErrCatalogUnauthorized
	}
	want, err := devicecatalog.DeriveToken(psk, server, deviceID)
	defer clear(want[:])
	if err != nil || subtle.ConstantTimeCompare(token[:], want[:]) != 1 {
		return nil, ErrCatalogUnauthorized
	}
	granted := make(map[string]bool)
	for _, g := range s.st.Grants {
		if g.DeviceID == deviceID {
			granted[g.ServiceID] = true
		}
	}
	out := make([]devicecatalog.Service, 0)
	for _, sv := range s.st.Services {
		if !granted[sv.ID] {
			continue
		}
		if len(out) == devicecatalog.MaxServices {
			return nil, ErrCatalogTooLarge
		}
		out = append(out, devicecatalog.Service{ID: sv.ID, Name: sv.Name,
			VirtualIP: sv.VirtualIP.String(), Port: int(sv.Port), Proto: string(sv.Proto)})
	}
	return out, nil
}

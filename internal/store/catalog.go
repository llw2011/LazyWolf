package store

import (
	"crypto/subtle"
	"errors"
	"net/netip"
	"slices"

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
	r, err := s.DeviceAppCatalog(deviceID, token, false)
	return r.Services, err
}

// DeviceAppCatalog selects both sides of every grant from the same
// authenticated snapshot. Old clients receive no implicit device peers.
func (s *Store) DeviceAppCatalog(deviceID string, token [32]byte, policy bool) (devicecatalog.Reply, error) {
	defer clear(token[:])
	return s.DeviceCatalogFor(deviceID, token, policy, devicecatalog.NoWindows)
}

// The caller holds the store lock through the authenticated read or update.
func (s *Store) catalogIndexLocked(deviceID string, token [32]byte) int {
	defer clear(token[:])
	if s.stateUncertain || !devicecatalog.ValidDeviceID(deviceID) {
		return -1
	}
	i := s.st.deviceIndex(deviceID)
	if i < 0 || s.st.Devices[i].Status != StatusActive || s.broken[deviceID] {
		return -1
	}
	psk, ok := s.sec.psks[deviceID]
	defer psk.Zero()
	if !ok || psk.IsZero() {
		return -1
	}
	server, err := keys.ParsePublicKey(s.st.ServerPublicKey)
	if err != nil {
		return -1
	}
	want, err := devicecatalog.DeriveToken(psk, server, deviceID)
	defer clear(want[:])
	if err != nil || subtle.ConstantTimeCompare(token[:], want[:]) != 1 {
		return -1
	}
	return i
}

// DeviceCatalogFor hides window-only entries from legacy clients, even when
// the same device can see a regular forwarded website on another grant.
func (s *Store) DeviceCatalogFor(deviceID string, token [32]byte, policy bool, browser devicecatalog.BrowserLevel) (devicecatalog.Reply, error) {
	defer clear(token[:])
	var empty devicecatalog.Reply
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := s.catalogIndexLocked(deviceID, token)
	if i < 0 {
		return empty, ErrCatalogUnauthorized
	}
	set := s.st.Settings
	r := devicecatalog.Reply{Purpose: s.st.Devices[i].Purpose, Format: devicecatalog.Format, Services: []devicecatalog.Service{}, ConnectPath: NormConnectPath(set.ConnectPath)}
	viewersByID, providersByIP := s.appDevicesLocked()
	policy = policy && s.appSessions[deviceID] > 0
	if r.ConnectPath == ConnectPathEnhanced {
		r.DeviceCIDR = set.DeviceCIDR.Masked().String()
	}
	allowed := map[string]bool{}
	viewers := map[string][]string{}
	for _, g := range s.st.Grants {
		if g.DeviceID == deviceID {
			allowed[g.ServiceID] = true
		}
		if viewersByID[g.DeviceID].active {
			viewers[g.ServiceID] = append(viewers[g.ServiceID], g.DeviceID)
		}
	}
	needed := map[string]bool{}
	for _, sv := range s.st.Services {
		if sv.IsFolder() || (sv.IsBrowser() && !sv.visibleWindow(browser)) {
			continue
		}
		ip := TargetIP(sv.TargetHost)
		if set.DeviceCIDR.Contains(ip) {
			provider := providersByIP[ip]
			if !viewersByID[deviceID].active || provider == "" || s.appSessions[provider] == 0 || sv.Proto != TCP || !IsBridgePort(sv.TargetPort) {
				continue
			}
			if provider == deviceID {
				if policy {
					for _, viewer := range viewers[sv.ID] {
						if viewer == provider {
							continue
						}
						if !slices.Contains(r.Published, sv.TargetPort) {
							r.Published = append(r.Published, sv.TargetPort)
						}
						if gen := s.appGenerations[Grant{DeviceID: viewer, ServiceID: sv.ID}].since; gen != 0 {
							needed[viewer] = true
							r.Routes = append(r.Routes, devicecatalog.AppRoute{ServiceID: sv.ID, PeerID: viewer, Port: sv.TargetPort, Inbound: true, Generation: gen})
						}
					}
				}
				continue
			}
			if gen := s.appGenerations[Grant{DeviceID: deviceID, ServiceID: sv.ID}].since; policy && allowed[sv.ID] && gen != 0 {
				needed[provider] = true
				r.Routes = append(r.Routes, devicecatalog.AppRoute{ServiceID: sv.ID, PeerID: provider, Port: sv.TargetPort, Generation: gen})
			}
		}
		if !allowed[sv.ID] {
			continue
		}
		if len(r.Services) == devicecatalog.MaxServices {
			return empty, ErrCatalogTooLarge
		}
		r.Services = append(r.Services, devicecatalog.Service{
			ID: sv.ID, Name: sv.Name, Description: sv.Description, VirtualIP: sv.VirtualIP.String(), Port: int(sv.Port), Proto: string(sv.Proto),
			Browser: sv.IsBrowser(), Dashboard: sv.Kind == KindDashboard,
		})
	}
	for _, d := range s.st.Devices {
		if needed[d.ID] {
			r.Peers = append(r.Peers, devicecatalog.Peer{ID: d.ID, Name: d.Name, TunnelIP: d.TunnelIP.Addr().String(), PublicKey: d.PublicKey})
		}
	}
	return r, nil
}

// Home clients receive only the app VIP and use the existing host proxy.
// Never send peer identities, direct routes or inbound listeners to them.
type appViewer struct {
	active bool
	mesh   bool
}

func (s *Store) appDevicesLocked() (map[string]appViewer, map[netip.Addr]string) {
	if NormConnectPath(s.st.Settings.ConnectPath) != ConnectPathEnhanced {
		return nil, nil
	}
	viewers := map[string]appViewer{}
	providers := map[netip.Addr]string{}
	for _, d := range s.st.Devices {
		if d.Status != StatusActive || s.broken[d.ID] || d.PublicKey == "" {
			continue
		}
		viewers[d.ID] = appViewer{active: true, mesh: d.mayShare()}
		if d.mayShare() {
			providers[d.TunnelIP.Addr()] = d.ID
		}
	}
	return viewers, providers
}

// Compatibility rewriting and explicit login limits must always pass
// through the application proxy, even on a direct-capable network.
func (sv Service) CanMesh() bool {
	strict, _ := sv.LoginProtected(false)
	return sv.Kind == "" && !sv.HTTPCompat && !strict
}

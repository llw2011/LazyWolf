package store

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// The publishing client and the console must agree on which local TCP
// listeners the client can bridge. Folder helpers have their own protocol.
var bridgePorts = append(slices.Clone(LoginPorts), 80, 443, 8080, 8443)

func BridgePorts() []uint16 { return slices.Clone(bridgePorts) }

func IsBridgePort(port uint16) bool { return slices.Contains(bridgePorts, port) }

// TargetIP returns the unwrapped IP literal, or the zero value for a DNS
// name. Match bracketed, dotted and IPv4-mapped forms to the same policy.
func TargetIP(host string) netip.Addr {
	ip, _ := netip.ParseAddr(strings.Trim(host, "[]."))
	return ip.Unmap()
}

// resolveProvider runs with the store lock held. A device retains its tunnel
// address even after revocation/deletion. Resolve against that allocation,
// never a name or a client-supplied address. The legacy custom-host form
// follows the same policy for tunnel IPs. Local and LAN services have no
// provider device and return the zero value.
func (s *Store) resolveProvider(st *State, sv Service, id string) (Device, error) {
	provider, err := s.lookupProvider(st, sv, id)
	if provider.ID != "" && NormConnectPath(st.Settings.ConnectPath) != ConnectPathEnhanced {
		return Device{}, fmt.Errorf("%w: provider requires enhanced mode", ErrInvalid)
	}
	return provider, err
}

// lookupProvider checks identity and publication eligibility even when
// paused. New grants and connections must use resolveProvider.
func (s *Store) lookupProvider(st *State, sv Service, id string) (Device, error) {
	if sv.IsBrowser() && id != "" {
		return Device{}, fmt.Errorf("%w: browser must run on the home host", ErrInvalid)
	}
	ip := TargetIP(sv.TargetHost)
	if id == "" && !st.Settings.DeviceCIDR.Contains(ip) {
		return Device{}, nil
	}
	i := slices.IndexFunc(st.Devices, func(d Device) bool {
		if id != "" {
			return d.ID == id
		}
		return d.TunnelIP.Addr() == ip
	})
	if i < 0 || st.Devices[i].Status != StatusActive || s.broken[st.Devices[i].ID] {
		return Device{}, fmt.Errorf("%w: provider is unavailable", ErrInvalid)
	}
	provider := st.Devices[i]
	if !provider.mayShare() {
		return Device{}, ErrPurposeScope
	}
	if sv.TargetHost != "" && ip != provider.TunnelIP.Addr() {
		return Device{}, fmt.Errorf("%w: provider address mismatch", ErrInvalid)
	}
	if sv.Proto != TCP || !IsBridgePort(sv.TargetPort) {
		return Device{}, fmt.Errorf("%w: unsupported provider port", ErrInvalid)
	}
	return provider, nil
}

func (s *Store) bindProvider(st *State, sv *Service, id string) (string, error) {
	provider, err := s.resolveProvider(st, *sv, id)
	if err != nil || provider.ID == "" {
		return "", err
	}
	addr := provider.TunnelIP.Addr()
	for _, other := range st.Services {
		if other.ID != sv.ID && other.Proto == sv.Proto && other.TargetPort == sv.TargetPort && TargetIP(other.TargetHost) == addr {
			return "", fmt.Errorf("%w: provider already shared on this port", ErrInvalid)
		}
	}
	sv.TargetHost = addr.String()
	return provider.ID, nil
}

// AddServiceWithGrants publishes an app and its initial recipients in a
// single validated state write, so catalog watchers never see a partial list.
// Pending recipients can be pre-authorized for ordinary apps only.
func (s *Store) AddServiceWithGrants(sv Service, providerID string, deviceIDs []string) (Service, error) {
	return s.AddReviewedService(sv, providerID, deviceIDs, nil)
}

// AddReviewedService prevents a slow website check from cancelling a new
// purpose request which the administrator has never seen. A non-nil map
// lists only the outstanding requests explicitly reviewed for cancellation.
func (s *Store) AddReviewedService(sv Service, providerID string, deviceIDs []string, reviewed map[string]string) (Service, error) {
	err := s.mutate(func(st *State, _ *vault) error {
		return s.addReviewedService(st, &sv, providerID, deviceIDs, reviewed)
	})
	if err != nil {
		return Service{}, committedTargets(err, "", sv.ID, "")
	}
	return sv.clone(), nil
}

// Caller owns the candidate state and commits the service, its grants and
// (where applicable) consumption of the device's request together.
func (s *Store) addReviewedService(st *State, sv *Service, providerID string, deviceIDs []string, reviewed map[string]string) error {
	if sv.IsFolder() {
		return fmt.Errorf("%w: use AddFolderApp to create a folder app", ErrInvalid)
	}
	sv.ID = newID("svc")
	if sv.IsBrowser() {
		if err := st.checkBrowserSite(*sv); err != nil {
			return err
		}
	}
	provider, err := s.bindProvider(st, sv, providerID)
	if err != nil {
		return err
	}
	if provider != "" && s.appSessions[provider] == 0 {
		return fmt.Errorf("%w: provider requires an active app session", ErrInvalid)
	}
	seen := make(map[string]bool, len(deviceIDs))
	for _, id := range deviceIDs {
		i := st.deviceIndex(id)
		if i < 0 || st.Devices[i].Status == StatusRevoked || s.broken[id] {
			return fmt.Errorf("%w: recipient is unavailable", ErrInvalid)
		}
		if id == provider {
			return fmt.Errorf("%w: provider cannot be a recipient", ErrInvalid)
		}
		if seen[id] {
			return fmt.Errorf("%w: duplicate recipient", ErrInvalid)
		}
		if reviewed != nil {
			d := st.Devices[i]
			d.ExpirePurpose(s.now())
			if reviewed[id] != d.PurposeRequest.ID {
				return ErrPurposeConflict
			}
		}
		if err := s.checkWindowGrantLocked(id, *sv); err != nil {
			return err
		}
		seen[id] = true
		st.Grants = append(st.Grants, Grant{DeviceID: id, ServiceID: sv.ID})
	}
	if !sv.VirtualIP.IsValid() {
		ip, err := allocate(st.Settings.ServiceCIDR, st.usedServiceIPs())
		if err != nil {
			return err
		}
		sv.VirtualIP = ip
	}
	*sv = sv.clone()
	st.Services = append(st.Services, *sv)
	return nil
}

package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"lazywolf/internal/folderfs"
)

const (
	maxFolderRootLen = 4096
	folderProposalID = "fpr"
)

func validateFolderRoot(root string) error {
	if root != strings.TrimSpace(root) || root == "" {
		return fmt.Errorf("%w: folder root must be non-empty without leading/trailing spaces", ErrInvalid)
	}
	if !utf8.ValidString(root) || len(root) > maxFolderRootLen {
		return fmt.Errorf("%w: folder root is not UTF-8 or longer than %d bytes", ErrInvalid, maxFolderRootLen)
	}
	for _, r := range root {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%w: folder root contains control characters", ErrInvalid)
		}
	}
	if !filepath.IsAbs(root) {
		return fmt.Errorf("%w: folder root must be an absolute path", ErrInvalid)
	}
	if filepath.Clean(root) != root {
		return fmt.Errorf("%w: folder root must be a clean absolute path", ErrInvalid)
	}
	return nil
}

func (s *Store) folderRootForbidden(root string) bool {
	if folderfs.LooksLikeDataDir(root) {
		return true
	}
	if s == nil || s.dir == "" {
		return false
	}
	return folderfs.Overlaps(root, s.dir)
}

func validateFolderService(st *State, sv Service) error {
	if sv.Kind != KindFolder {
		return fmt.Errorf("%w: service %q is not a folder app", ErrInvalid, sv.Name)
	}
	if sv.Port != 0 || sv.TargetPort != 0 || sv.Proto != "" || sv.TargetHost != "" || sv.HTTPCompat || sv.LoginProtect != nil {
		return fmt.Errorf("%w: folder app %q must not have a mesh target or port", ErrInvalid, sv.Name)
	}
	if err := validateFolderRoot(sv.FolderRoot); err != nil {
		return fmt.Errorf("folder app %q: %w", sv.Name, err)
	}
	if sv.FolderDeviceID == "" {
		return fmt.Errorf("%w: folder app %q has no device", ErrInvalid, sv.Name)
	}
	i := st.deviceIndex(sv.FolderDeviceID)
	if i < 0 {
		return fmt.Errorf("%w: folder app %q references unknown device", ErrInvalid, sv.Name)
	}
	if st.Devices[i].Status != StatusActive {
		return fmt.Errorf("%w: folder app %q device is not active", ErrInvalid, sv.Name)
	}
	return nil
}

func (st *State) validateFolderProposals(live, svcIDs, svcNames map[string]bool) error {
	seen := map[string]bool{}
	for _, p := range st.FolderProposals {
		if p.ID == "" || seen[p.ID] || live[p.ID] || svcIDs[p.ID] {
			return fmt.Errorf("%w: duplicate or empty folder proposal id %q", ErrInvalid, p.ID)
		}
		seen[p.ID] = true
		if err := validateName("folder proposal", p.Name); err != nil {
			return err
		}
		key := strings.ToLower(p.Name)
		if svcNames[key] {
			return fmt.Errorf("%w: folder proposal name %q already used by a service", ErrInvalid, p.Name)
		}
		if err := validateFolderRoot(p.Root); err != nil {
			return fmt.Errorf("folder proposal %q: %w", p.ID, err)
		}
		if p.DeviceID == "" || !live[p.DeviceID] {
			return fmt.Errorf("%w: folder proposal %q references unknown device", ErrInvalid, p.ID)
		}
		i := st.deviceIndex(p.DeviceID)
		if i < 0 || st.Devices[i].Status != StatusActive {
			return fmt.Errorf("%w: folder proposal %q device is not active", ErrInvalid, p.ID)
		}
		if p.CreatedAt.IsZero() {
			return fmt.Errorf("%w: folder proposal %q has no created_at", ErrInvalid, p.ID)
		}
	}
	return nil
}

func (st *State) proposalIndex(id string) int {
	for i, p := range st.FolderProposals {
		if p.ID == id {
			return i
		}
	}
	return -1
}

// AddFolderApp creates an authorized folder app on an active device.
// The folder is not granted to family devices and is not a mesh service.
func (s *Store) AddFolderApp(name, deviceID, root string) (Service, error) {
	var out Service
	err := s.mutate(func(st *State, _ *vault) error {
		name = strings.TrimSpace(name)
		root = filepath.Clean(strings.TrimSpace(root))
		if err := validateName("service", name); err != nil {
			return err
		}
		if err := validateFolderRoot(root); err != nil {
			return err
		}
		if s.folderRootForbidden(root) {
			return fmt.Errorf("%w: the server data directory cannot be used as a workspace", ErrInvalid)
		}
		i := st.deviceIndex(deviceID)
		if i < 0 {
			return fmt.Errorf("device %q: %w", deviceID, ErrNotFound)
		}
		if st.Devices[i].Status != StatusActive {
			return fmt.Errorf("%w: folder apps require an active device", ErrInvalid)
		}
		ip, err := allocate(st.Settings.ServiceCIDR, st.usedServiceIPs())
		if err != nil {
			return err
		}
		out = Service{
			ID:             newID("svc"),
			Name:           name,
			VirtualIP:      ip,
			Kind:           KindFolder,
			FolderDeviceID: deviceID,
			FolderRoot:     root,
		}
		st.Services = append(st.Services, out)
		return nil
	})
	if err != nil {
		return Service{}, committedTargets(err, "", out.ID, "")
	}
	return out.clone(), nil
}

// ProposeFolderApp records a pending folder app. It is not created
// until ConfirmFolderProposal is called from the console.
func (s *Store) ProposeFolderApp(name, deviceID, root, tokenID string) (FolderProposal, error) {
	return s.proposeFolderApp(name, deviceID, root, tokenID, "")
}

// ProposeFolderAppWithVersion additionally binds the write to the
// permissions checked when the request began, before its body was read.
func (s *Store) ProposeFolderAppWithVersion(name, deviceID, root, tokenID, expected string) (FolderProposal, error) {
	if expected == "" {
		return FolderProposal{}, ErrTokenPermissionsChanged
	}
	return s.proposeFolderApp(name, deviceID, root, tokenID, expected)
}

func (s *Store) proposeFolderApp(name, deviceID, root, tokenID, expected string) (FolderProposal, error) {
	var out FolderProposal
	err := s.mutate(func(st *State, _ *vault) error {
		now := s.now().UTC()
		t, err := st.activeAgentToken(tokenID, now)
		if err != nil {
			return err
		}
		if (expected != "" && expected != t.PermissionVersion()) || !t.CanProposeFolder(deviceID) {
			return ErrTokenPermissionsChanged
		}
		name = strings.TrimSpace(name)
		root = filepath.Clean(strings.TrimSpace(root))
		if err := validateName("folder proposal", name); err != nil {
			return err
		}
		if err := validateFolderRoot(root); err != nil {
			return err
		}
		if s.folderRootForbidden(root) {
			return fmt.Errorf("%w: the server data directory cannot be used as a workspace", ErrInvalid)
		}
		i := st.deviceIndex(deviceID)
		if i < 0 {
			return fmt.Errorf("device %q: %w", deviceID, ErrNotFound)
		}
		if st.Devices[i].Status != StatusActive {
			return fmt.Errorf("%w: folder apps require an active device", ErrInvalid)
		}
		out = FolderProposal{
			ID:        newID(folderProposalID),
			Name:      name,
			DeviceID:  deviceID,
			Root:      root,
			TokenID:   tokenID,
			CreatedAt: now,
		}
		st.FolderProposals = append(st.FolderProposals, out)
		return nil
	})
	if err != nil {
		return FolderProposal{}, err
	}
	return out, nil
}

func (st *State) folderProposalAllowed(p FolderProposal, now time.Time) error {
	t, err := st.activeAgentToken(p.TokenID, now)
	if err != nil {
		return err
	}
	if !t.CanProposeFolder(p.DeviceID) {
		return ErrTokenPermissionsChanged
	}
	if i := st.deviceIndex(p.DeviceID); i < 0 || st.Devices[i].Status != StatusActive {
		return ErrNotFound
	}
	return nil
}

// ConfirmFolderProposal turns a pending proposal into a folder app.
// The proposing token is not added to any allowlist automatically.
func (s *Store) ConfirmFolderProposal(id string) (Service, error) {
	var out Service
	err := s.mutate(func(st *State, _ *vault) error {
		i := st.proposalIndex(id)
		if i < 0 {
			return fmt.Errorf("folder proposal %q: %w", id, ErrNotFound)
		}
		p := st.FolderProposals[i]
		if err := st.folderProposalAllowed(p, s.now()); err != nil {
			return err
		}
		if s.folderRootForbidden(p.Root) {
			return fmt.Errorf("%w: the server data directory cannot be used as a workspace", ErrInvalid)
		}
		ip, err := allocate(st.Settings.ServiceCIDR, st.usedServiceIPs())
		if err != nil {
			return err
		}
		out = Service{
			ID:             newID("svc"),
			Name:           p.Name,
			VirtualIP:      ip,
			Kind:           KindFolder,
			FolderDeviceID: p.DeviceID,
			FolderRoot:     p.Root,
		}
		st.FolderProposals = append(st.FolderProposals[:i], st.FolderProposals[i+1:]...)
		st.Services = append(st.Services, out)
		return nil
	})
	if err != nil {
		return Service{}, committedTargets(err, "", out.ID, "")
	}
	return out.clone(), nil
}

// RejectFolderProposal drops a pending proposal without creating an app.
func (s *Store) RejectFolderProposal(id string) error {
	return s.mutate(func(st *State, _ *vault) error {
		i := st.proposalIndex(id)
		if i < 0 {
			return fmt.Errorf("folder proposal %q: %w", id, ErrNotFound)
		}
		st.FolderProposals = append(st.FolderProposals[:i], st.FolderProposals[i+1:]...)
		return nil
	})
}

// FolderProposals hides expired requests immediately, even before the
// next mutation prunes them from storage.
func (s *Store) FolderProposals() []FolderProposal {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	out := make([]FolderProposal, 0, len(s.st.FolderProposals))
	for _, p := range s.st.FolderProposals {
		if s.st.folderProposalAllowed(p, now) == nil {
			out = append(out, p)
		}
	}
	return out
}

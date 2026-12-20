package store

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"lazywolf/internal/devicecatalog"
)

var (
	ErrShareConflict   = errors.New("sharing request changed")
	ErrShareOffline    = errors.New("provider is offline")
	ErrShareRecipients = errors.New("invalid sharing recipients")
)

// Approval must not implicitly cancel a live purpose change on either end.
func (d Device) readyForShareReview(now time.Time) bool {
	d.ExpirePurpose(now)
	return d.Status == StatusActive && d.PurposeRequest.ID == ""
}

func (st *State) canRequestShare(d Device, now time.Time) bool {
	return d.Purpose == devicecatalog.PurposeOffice && st.permitsPurpose(d.Purpose) && d.readyForShareReview(now)
}

// Never stat a device-supplied path on the home computer. Only the provider's
// local helper may resolve it and check the actual volume and data directory.
func validShareRoot(root string) bool {
	return validateFolderRoot(root) == nil && filepath.Dir(root) != root &&
		!strings.HasPrefix(root, `\\`) && !strings.HasPrefix(root, "//") &&
		!strings.Contains(strings.TrimPrefix(root, filepath.VolumeName(root)), ":")
}

func providedShare(d Device, sv Service) (devicecatalog.ShareItem, bool) {
	item := devicecatalog.ShareItem{ID: sv.ID, Name: sv.Name, Status: "active"}
	switch {
	case sv.IsFolder() && sv.FolderDeviceID == d.ID:
		item.Kind, item.Root = "folder", sv.FolderRoot
	case sv.Kind == "" && sv.Proto == TCP && IsBridgePort(sv.TargetPort) && TargetIP(sv.TargetHost) == d.TunnelIP.Addr():
		item.Port = int(sv.TargetPort)
		item.Kind = devicecatalog.ShareKind(item.Port)
	default:
		return item, false
	}
	return item, true
}

func (s *Store) DeviceShares(id string, token [32]byte) (devicecatalog.ShareState, error) {
	defer clear(token[:])
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := s.deviceWriteIndexLocked(id, token, devicecatalog.DeriveShareToken)
	if i < 0 {
		return devicecatalog.ShareState{}, ErrCatalogUnauthorized
	}
	now := s.now()
	d := s.st.Devices[i]
	d.ExpirePurpose(now)
	view := devicecatalog.ShareState{
		DeviceName: d.Name, Purpose: d.Purpose,
		PurposePending: d.PurposeRequest.ID != "", PurposeExpiresAt: d.PurposeRequest.ExpiresAt,
		CanOffice: s.st.permitsPurpose(devicecatalog.PurposeOffice),
		Online:    s.appSessions[id] > 0,
		CanShare:  s.st.canRequestShare(d, now) && s.appSessions[id] > 0,
		Items:     []devicecatalog.ShareItem{}}
	// Time alone can expire requests between writes. Derive a read-only
	// snapshot with the same receipt limit and ordering as the next write.
	snapshot := s.st
	snapshot.shareQueue = nil
	for _, p := range s.st.shareQueue {
		if p.DeviceID == id {
			snapshot.shareQueue = append(snapshot.shareQueue, p)
		}
	}
	snapshot.pruneShareQueue(now)
	for _, p := range snapshot.shareQueue {
		view.Items = append(view.Items, p.item(now))
	}
	counts := map[string]int{}
	live := map[string]bool{}
	for _, d := range s.st.Devices {
		live[d.ID] = d.Status == StatusActive && !s.broken[d.ID]
	}
	for _, g := range s.st.Grants {
		if live[g.DeviceID] {
			counts[g.ServiceID]++
		}
	}
	for _, sv := range s.st.Services {
		if item, ok := providedShare(d, sv); ok {
			item.Recipients = counts[sv.ID]
			view.Items = append(view.Items, item)
		}
	}
	return view, nil
}

// A member cannot nominate another device, a LAN server or a recipient.
// All these fields are derived from the enrollment or the admin decision.
func (s *Store) ChangeDeviceShares(id string, token [32]byte, c devicecatalog.ShareChange) (devicecatalog.ShareState, error) {
	defer clear(token[:])
	if !c.Valid() {
		return devicecatalog.ShareState{}, ErrInvalid
	}
	change := func(st *State) error {
		i := s.deviceWriteIndexLocked(id, token, devicecatalog.DeriveShareToken)
		if i < 0 {
			return ErrCatalogUnauthorized
		}
		d := st.Devices[i]
		now := s.now().UTC()
		if c.CancelID != "" {
			for i, p := range st.shareQueue {
				if p.DeviceID == id && p.ID == c.CancelID && p.Status == "pending" && now.Before(p.ExpiresAt) {
					st.finishShare(i, "cancelled")
					return nil
				}
			}
			return ErrShareConflict
		}
		if c.StopID != "" {
			index := st.serviceIndex(c.StopID)
			if index < 0 {
				return ErrShareConflict
			}
			item, ok := providedShare(d, st.Services[index])
			if !ok {
				return ErrShareConflict
			}
			st.Services = slices.Delete(st.Services, index, index+1)
			st.Grants = slices.DeleteFunc(st.Grants, func(g Grant) bool { return g.ServiceID == c.StopID })
			if st.makeShareRoom() {
				st.shareQueue = append(st.shareQueue, ShareRequest{ID: item.ID, DeviceID: id, Name: item.Name, Kind: item.Kind, Port: item.Port, Root: item.Root, Status: "stopped", CreatedAt: now, ExpiresAt: now.Add(purposeTTL)})
			}
			return nil
		}
		if !st.canRequestShare(d, now) {
			return ErrShareConflict
		}
		if s.appSessions[id] == 0 {
			return ErrShareOffline
		}
		if c.Kind == "folder" && !validShareRoot(c.Root) {
			return ErrInvalid
		}
		if st.shareCollision(d, c.Name, c.Root, c.Port) {
			return ErrShareConflict
		}
		count := 0
		for _, p := range st.shareQueue {
			if p.DeviceID != id || p.Status != "pending" {
				continue
			}
			count++
			if strings.EqualFold(p.Name, c.Name) || sameShareTarget(p.Root, p.Port, c.Root, c.Port) {
				return ErrShareConflict
			}
		}
		st.shareQueue = slices.DeleteFunc(st.shareQueue, func(p ShareRequest) bool {
			return p.DeviceID == id && p.Status != "pending" && sameShareTarget(p.Root, p.Port, c.Root, c.Port)
		})
		if count >= maxPendingShares || !st.makeShareRoom() {
			return ErrShareConflict
		}
		st.shareQueue = append(st.shareQueue, ShareRequest{ID: newID("shr"), DeviceID: id, Name: c.Name, Kind: c.Kind, Port: c.Port, Root: c.Root, CreatedAt: now, ExpiresAt: now.Add(purposeTTL), Status: "pending"})
		return nil
	}
	var err error
	if c.StopID != "" {
		err = s.mutate(func(st *State, _ *vault) error { return change(st) })
	} else {
		err = s.changeShareQueue(change)
	}
	if err != nil {
		return devicecatalog.ShareState{}, committedTargets(err, id, c.StopID, "")
	}
	return s.DeviceShares(id, token)
}

func sameShareTarget(root string, port int, other string, target int) bool {
	return port == target && (port != 0 || strings.EqualFold(root, other))
}

func (st *State) shareCollision(d Device, name, root string, port int) bool {
	for _, sv := range st.Services {
		if strings.EqualFold(sv.Name, name) {
			return true
		}
		if item, ok := providedShare(d, sv); ok && sameShareTarget(item.Root, item.Port, root, port) {
			return true
		}
	}
	for _, p := range st.FolderProposals {
		if strings.EqualFold(p.Name, name) {
			return true
		}
	}
	return false
}

func (s *Store) ShareRequests() []ShareRequest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	out := []ShareRequest{}
	for _, p := range s.st.shareQueue {
		if p.Status == "pending" && now.Before(p.ExpiresAt) && !s.broken[p.DeviceID] {
			out = append(out, p)
		}
	}
	return out
}

func (s *Store) DecideShare(requestID, decision string, recipients []string) (string, string, error) {
	if decision != "reject" && decision != "approve" || decision == "reject" && len(recipients) != 0 {
		return "", "", ErrInvalid
	}
	var provider, service string
	change := func(st *State) error {
		i := slices.IndexFunc(st.shareQueue, func(p ShareRequest) bool { return p.ID == requestID })
		if i < 0 {
			return ErrShareConflict
		}
		p := st.shareQueue[i]
		now := s.now()
		if p.Status != "pending" || !now.Before(p.ExpiresAt) {
			return ErrShareConflict
		}
		provider = p.DeviceID
		if decision == "reject" {
			st.finishShare(i, "rejected")
			return nil
		}
		n := st.deviceIndex(provider)
		if n < 0 || s.broken[provider] || !st.canRequestShare(st.Devices[n], now) {
			return ErrShareConflict
		}
		if s.appSessions[provider] == 0 {
			return ErrShareOffline
		}
		if st.shareCollision(st.Devices[n], p.Name, p.Root, p.Port) {
			return ErrShareConflict
		}
		if p.Kind == "folder" {
			if len(recipients) != 0 {
				return ErrShareRecipients
			}
			if !validShareRoot(p.Root) {
				return ErrInvalid
			}
			ip, err := allocate(st.Settings.ServiceCIDR, st.usedServiceIPs())
			if err != nil {
				return err
			}
			service = newID("svc")
			st.Services = append(st.Services, Service{ID: service, Name: p.Name, Kind: KindFolder, VirtualIP: ip, FolderDeviceID: provider, FolderRoot: p.Root})
		} else {
			if len(recipients) == 0 || len(recipients) > devicecatalog.MaxServices {
				return ErrShareRecipients
			}
			seen := map[string]bool{}
			for _, id := range recipients {
				k := st.deviceIndex(id)
				if id == provider || seen[id] || k < 0 || s.broken[id] || !st.Devices[k].readyForShareReview(now) {
					return ErrShareRecipients
				}
				seen[id] = true
			}
			port := uint16(p.Port)
			sv := Service{Name: p.Name, Proto: TCP, Port: port, TargetPort: port}
			switch port {
			case 8080:
				sv.Port = 80
			case 8443:
				sv.Port = 443
			}
			if err := s.addReviewedService(st, &sv, provider, recipients, map[string]string{}); err != nil {
				return err
			}
			service = sv.ID
		}
		st.shareQueue = slices.Delete(st.shareQueue, i, i+1)
		return nil
	}
	var err error
	if decision == "reject" {
		err = s.changeShareQueue(change)
	} else {
		err = s.mutate(func(st *State, _ *vault) error { return change(st) })
	}
	if err != nil {
		return provider, "", committedTargets(err, provider, service, "")
	}
	return provider, service, nil
}

package store

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
)

const purposeTTL = 24 * time.Hour

var (
	ErrPurposeMode     = fmt.Errorf("%w: office invitations require enhanced mode", ErrInvalid)
	ErrPurposeScope    = fmt.Errorf("%w: home devices cannot publish peer apps", ErrInvalid)
	ErrPurposeConflict = errors.New("purpose request is no longer current")
	ErrPurposeProvider = errors.New("remove this device's publications before switching to home")
	ErrPurposeGrants   = fmt.Errorf("%w: select the applications for the new purpose again", ErrInvalid)
)

func (st *State) permitsPurpose(p string) bool {
	return p != devicecatalog.PurposeOffice || NormConnectPath(st.Settings.ConnectPath) == ConnectPathEnhanced
}

// Only existing devices migrated from pre-purpose installations may have
// legacy scope. Neither invitation creation nor requests can select it.
func (d Device) mayShare() bool {
	return d.Purpose == devicecatalog.PurposeOffice || d.Purpose == devicecatalog.PurposeLegacy
}

func (d Device) purposeState(office bool) devicecatalog.PurposeState {
	state := devicecatalog.PurposeState{Purpose: d.Purpose, CanOffice: office, Result: d.PurposeResult}
	if d.PurposeRequest != (devicecatalog.PurposeRequest{}) {
		state.Request = &d.PurposeRequest
	}
	return state
}

func (d *Device) finishPurpose(result string) {
	d.PurposeResult = result
	d.PurposeRequest = devicecatalog.PurposeRequest{}
}

// Expiration is checked on reads and again under the decision lock. Viewing
// the queue never writes to disk or requires a timer.
func (d *Device) ExpirePurpose(now time.Time) {
	if d.PurposeRequest.ID != "" && !now.Before(d.PurposeRequest.ExpiresAt) {
		d.finishPurpose("expired")
	}
}

func (st *State) validatePurposes() error {
	office := st.permitsPurpose(devicecatalog.PurposeOffice)
	// Purpose gates publication, never receipt of an explicit app grant.
	// Provider checks are enforced by resolveProvider and the live catalog.
	for _, d := range st.Devices {
		if !d.purposeState(office).Valid() || d.Status != StatusActive && d.PurposeRequest.ID != "" {
			return fmt.Errorf("%w: invalid device purpose or pending request", ErrInvalid)
		}
	}
	return nil
}

// Do not let a stale approval restore a withdrawn grant or supersede another
// admin's assignment. This also covers service deletion and agent actions.
func invalidatePurposeRequests(prev, next *State, now time.Time) {
	var changed map[string]bool
	for i := range next.Devices {
		d := &next.Devices[i]
		d.ExpirePurpose(now)
		if d.PurposeRequest.ID == "" {
			continue
		}
		if changed == nil {
			// Compute the symmetric difference once, only while requests exist.
			changed = make(map[string]bool)
			removed := make(map[Grant]bool, len(prev.Grants))
			for _, g := range prev.Grants {
				removed[g] = true
			}
			for _, g := range next.Grants {
				if !removed[g] {
					changed[g.DeviceID] = true
				}
				delete(removed, g)
			}
			for g := range removed {
				changed[g.DeviceID] = true
			}
		}
		if d.Status != StatusActive || !next.permitsPurpose(d.PurposeRequest.Target) || changed[d.ID] {
			d.finishPurpose("cancelled")
		}
	}
}

// ApprovalKey identifies the exact application an administrator reviewed.
// It is an optimistic concurrency check, never a credential. Do not expose
// the key to devices or agents (their views omit the underlying LAN target).
func (sv Service) ApprovalKey() string {
	if sv.IsFolder() {
		return ""
	}
	b, err := json.Marshal(sv)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Caller holds s.mu for the entire read or mutation, including authentication.
func (s *Store) purposeIndexLocked(id string, token [32]byte) int {
	defer clear(token[:])
	return s.deviceWriteIndexLocked(id, token, devicecatalog.DerivePurposeToken)
}

func (s *Store) deviceWriteIndexLocked(id string, token [32]byte, derive func(keys.PresharedKey, keys.PublicKey, string) ([32]byte, error)) int {
	defer clear(token[:])
	i := s.st.deviceIndex(id)
	if s.stateUncertain || i < 0 || s.st.Devices[i].Status != StatusActive || s.broken[id] {
		return -1
	}
	psk := s.sec.psks[id]
	defer psk.Zero()
	server, err := keys.ParsePublicKey(s.st.ServerPublicKey)
	if err != nil {
		return -1
	}
	want, err := derive(psk, server, id)
	defer clear(want[:])
	if err != nil || subtle.ConstantTimeCompare(want[:], token[:]) != 1 {
		return -1
	}
	return i
}

func (s *Store) DevicePurpose(id string, token [32]byte) (devicecatalog.PurposeState, error) {
	defer clear(token[:])
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := s.purposeIndexLocked(id, token)
	if i < 0 {
		return devicecatalog.PurposeState{}, ErrCatalogUnauthorized
	}
	d := s.st.Devices[i]
	d.ExpirePurpose(s.now())
	return d.purposeState(s.st.permitsPurpose(devicecatalog.PurposeOffice)), nil
}

func (s *Store) ChangeDevicePurpose(id string, token [32]byte, change devicecatalog.PurposeChange) (devicecatalog.PurposeState, error) {
	defer clear(token[:])
	var result devicecatalog.PurposeState
	err := s.mutate(func(st *State, _ *vault) error {
		i := s.purposeIndexLocked(id, token)
		if i < 0 {
			return ErrCatalogUnauthorized
		}
		if !change.Valid() {
			return ErrInvalid
		}
		d := &st.Devices[i]
		now := s.now().UTC()
		d.ExpirePurpose(now)
		if change.CancelID != "" {
			if d.PurposeRequest.ID != change.CancelID {
				return ErrPurposeConflict
			}
			d.finishPurpose("cancelled")
		} else {
			if d.PurposeRequest.ID != "" || d.Purpose == change.Target {
				return ErrPurposeConflict
			}
			if !st.permitsPurpose(change.Target) {
				return ErrPurposeMode
			}
			d.PurposeResult = ""
			d.PurposeRequest = devicecatalog.PurposeRequest{ID: newID("req"), Target: change.Target, ExpiresAt: now.Add(purposeTTL)}
		}
		result = d.purposeState(st.permitsPurpose(devicecatalog.PurposeOffice))
		return nil
	})
	if err != nil {
		return devicecatalog.PurposeState{}, err
	}
	return result, nil
}

// PurposeDelta is the committed grant change for the administrator audit log.
type PurposeDelta struct {
	Added, Removed, Unpublished []string
	Withdrawn                   []Grant
}

// PublicationReview identifies exactly what the admin chose to stop sharing.
// An empty recipients map must be explicit even for a currently unused app.
type PublicationReview struct {
	ServiceID  string                          `json:"service_id"`
	Key        string                          `json:"approval_key"`
	Recipients map[string]PublicationRecipient `json:"recipients"`
}

type PublicationRecipient struct {
	Name      string       `json:"name"`
	Status    DeviceStatus `json:"status"`
	RequestID string       `json:"request_id"`
}

// Called only on the candidate state of a home approval. Never run a sequence
// of individual deletes: any change in outgoing recipients, their outstanding
// requests or the reviewed apps must abort the entire decision.
func (st *State) withdrawPublications(d *Device, reviews []PublicationReview, delta *PurposeDelta) error {
	published := make(map[string]PublicationReview)
	for _, sv := range st.Services {
		if sv.IsFolder() || TargetIP(sv.TargetHost) != d.TunnelIP.Addr() {
			continue
		}
		published[sv.ID] = PublicationReview{sv.ID, sv.ApprovalKey(), make(map[string]PublicationRecipient)}
	}
	if len(published) != len(reviews) {
		return ErrPurposeProvider
	}
	if len(published) == 0 {
		return nil
	}
	for _, g := range st.Grants {
		if app, ok := published[g.ServiceID]; ok {
			i := st.deviceIndex(g.DeviceID)
			if i < 0 {
				return ErrPurposeProvider
			}
			recipient := st.Devices[i]
			app.Recipients[g.DeviceID] = PublicationRecipient{recipient.Name, recipient.Status, recipient.PurposeRequest.ID}
		}
	}
	stop := make(map[string]bool, len(reviews))
	for _, r := range reviews {
		want, ok := published[r.ServiceID]
		if !ok || stop[r.ServiceID] || r.Key == "" || want.Key != r.Key || r.Recipients == nil || !maps.Equal(r.Recipients, want.Recipients) {
			return ErrPurposeProvider
		}
		stop[r.ServiceID] = true
		delta.Unpublished = append(delta.Unpublished, r.ServiceID)
	}
	st.Services = slices.DeleteFunc(st.Services, func(sv Service) bool { return stop[sv.ID] })
	st.Grants = slices.DeleteFunc(st.Grants, func(g Grant) bool {
		if !stop[g.ServiceID] {
			return false
		}
		delta.Withdrawn = append(delta.Withdrawn, g)
		return true
	})
	return nil
}

// DecidePurpose is the sole purpose transition. Selection, scope checks,
// replacement and session invalidation are one store commit. A missing
// selection is not interpreted as a request to revoke all applications.
func (s *Store) DecidePurpose(id, requestID, decision string, services, reviewed []string) (PurposeDelta, error) {
	return s.DecidePurposeWithPublications(id, requestID, decision, services, reviewed, nil)
}

// DecidePurposeWithPublications is the admin-only extended review. Existing
// callers continue to fail closed when a device is still providing services.
func (s *Store) DecidePurposeWithPublications(id, requestID, decision string, services, reviewed []string, publications []PublicationReview) (PurposeDelta, error) {
	var delta PurposeDelta
	err := s.mutate(func(st *State, _ *vault) error {
		i := st.deviceIndex(id)
		if i < 0 || st.Devices[i].Status != StatusActive || s.broken[id] {
			return ErrPurposeConflict
		}
		d := &st.Devices[i]
		req := d.PurposeRequest
		if requestID == "" || requestID != req.ID || !s.now().Before(req.ExpiresAt) {
			return ErrPurposeConflict
		}
		if len(publications) > 0 && (decision != "approve" || req.Target != devicecatalog.PurposeHome) {
			return ErrPurposeProvider
		}
		if decision == "reject" && len(services) == 0 && len(reviewed) == 0 {
			d.finishPurpose("rejected")
			return nil
		}
		if decision != "approve" || services == nil || len(services) != len(reviewed) || len(services) > devicecatalog.MaxServices {
			return ErrPurposeGrants
		}
		if !st.permitsPurpose(req.Target) {
			return ErrPurposeMode
		}
		if req.Target == devicecatalog.PurposeHome {
			if err := st.withdrawPublications(d, publications, &delta); err != nil {
				return err
			}
		}
		d.Purpose = req.Target
		selected := make(map[string]bool, len(services))
		for index, sid := range services {
			si := st.serviceIndex(sid)
			if si < 0 || selected[sid] || st.Services[si].IsFolder() {
				return ErrPurposeGrants
			}
			sv := st.Services[si]
			if reviewed[index] == "" || reviewed[index] != sv.ApprovalKey() {
				return ErrPurposeGrants
			}
			// A mode change pauses peer apps. An explicitly reviewed existing
			// grant may survive, but cannot be created or used while paused.
			retained := st.hasGrant(id, sid)
			resolve := s.resolveProvider
			if retained {
				resolve = s.lookupProvider
			}
			provider, err := resolve(st, sv, "")
			if err != nil || provider.ID == id {
				return ErrPurposeGrants
			}
			selected[sid] = true
			if !retained {
				if err := s.checkWindowGrantLocked(id, sv); err != nil {
					return err
				}
				delta.Added = append(delta.Added, sid)
			}
		}
		st.Grants = slices.DeleteFunc(st.Grants, func(g Grant) bool {
			if g.DeviceID != id || selected[g.ServiceID] {
				return false
			}
			delta.Removed = append(delta.Removed, g.ServiceID)
			return true
		})
		for _, sid := range delta.Added {
			st.Grants = append(st.Grants, Grant{DeviceID: id, ServiceID: sid})
		}
		d.finishPurpose("approved")
		return nil
	})
	return delta, err
}

package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// An invalidated selection stays visible and editable even if it was the
// token's only scope. This reserved digest can never authorize a snapshot.
const retiredDashboardKey = "0000000000000000000000000000000000000000000000000000000000000000"

// DashboardChecksInput permits an omitted selection, but rejects null and
// duplicate JSON fields before a later value can replace an earlier choice.
type DashboardChecksInput []string

func (d *DashboardChecksInput) UnmarshalJSON(data []byte) error {
	var pairs []string
	if *d != nil || json.Unmarshal(data, &pairs) != nil || pairs == nil {
		return errors.New("invalid dashboard_checks")
	}
	*d = pairs
	return nil
}

// AllowsDashboard checks the explicit approval only. The caller must also
// authenticate the credential and check its lifetime and permission version.
func (t AgentToken) AllowsDashboard(sv Service) bool {
	if sv.Kind != KindDashboard || !validGeneratedID(sv.ID, "svc_") || t.AppAccess == "" ||
		!t.validAppAccess() || !t.HasScope(ScopeDashboardSnapshot) {
		return false
	}
	key := sv.ApprovalKey()
	return key != "" && key != retiredDashboardKey && slices.Contains(t.DashboardChecks, sv.ID+"/"+key)
}

func parseDashboardCheck(pair string) (string, string, bool) {
	id, key, ok := strings.Cut(pair, "/")
	return id, key, ok && validGeneratedID(id, "svc_") && len(key) == 2*sha256.Size && isHex(key)
}

func (st *State) validateDashboardChecks(t AgentToken, stored bool) error {
	if t.HasScope(ScopeDashboardSnapshot) != (len(t.DashboardChecks) != 0) ||
		(len(t.DashboardChecks) != 0 && t.AppAccess == "") {
		return fmt.Errorf("%w: select dashboards and specify app access", ErrInvalid)
	}
	seen := make(map[string]bool)
	for _, pair := range t.DashboardChecks {
		id, key, ok := parseDashboardCheck(pair)
		if !ok || seen[id] {
			return fmt.Errorf("%w: invalid dashboard check", ErrInvalid)
		}
		seen[id] = true
		i := st.serviceIndex(id)
		if stored && key == retiredDashboardKey && (i < 0 || st.Services[i].Kind == KindDashboard) {
			continue
		}
		if i < 0 || st.Services[i].Kind != KindDashboard || key == retiredDashboardKey || key != st.Services[i].ApprovalKey() {
			return fmt.Errorf("%w: dashboard selection changed", ErrInvalid)
		}
	}
	return nil
}

// Retire approvals together with the site edit. Restoring a previous target
// or pin later cannot revive a credential or an operation using the old view.
func (st *State) retireDashboard(id string) {
	for i := range st.AgentTokens {
		t := &st.AgentTokens[i]
		for j, pair := range t.DashboardChecks {
			if service, key, _ := strings.Cut(pair, "/"); service == id && key != retiredDashboardKey {
				t.DashboardChecks[j] = id + "/" + retiredDashboardKey
				t.PermissionsRevision = newID("prm")
			}
		}
	}
}

type dashboardWatch struct {
	tokenID, version, serviceID string
}

func (s *Store) dashboardLocked(w dashboardWatch) (Service, error) {
	if s.stateUncertain {
		return Service{}, ErrStateQuarantined
	}
	t, err := s.st.activeAgentToken(w.tokenID, s.now())
	if err != nil {
		return Service{}, err
	}
	i := s.st.serviceIndex(w.serviceID)
	if t.PermissionVersion() != w.version || i < 0 || !t.AllowsDashboard(s.st.Services[i]) {
		return Service{}, ErrTokenPermissionsChanged
	}
	return s.st.Services[i], nil
}

// OpenAgentDashboard binds an authenticated snapshot to the current target
// and certificate under the same lock as the revocation subscription. Call
// release when done. The caller enforces the deadline and credential expiry.
func (s *Store) OpenAgentDashboard(t AgentToken, id string) (BrowserSiteGrant, func(), error) {
	w := dashboardWatch{tokenID: t.ID, version: t.PermissionVersion(), serviceID: id}
	s.mu.Lock()
	defer s.mu.Unlock()
	sv, err := s.dashboardLocked(w)
	if err != nil {
		return BrowserSiteGrant{}, nil, err
	}
	start, err := sv.BrowserURL(s.st.Settings)
	if err != nil {
		return BrowserSiteGrant{}, nil, err
	}
	if s.dashboardWatches == nil {
		s.dashboardWatches = make(map[chan struct{}]dashboardWatch)
	}
	ch := make(chan struct{})
	s.dashboardWatches[ch] = w
	release := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.dashboardWatches, ch)
	}
	return BrowserSiteGrant{
		Start: start, Kind: sv.Kind, CertificateSHA256: sv.BrowserCertSHA256,
		AllowExpired: sv.BrowserAllowExpired, Revoked: ch,
	}, release, nil
}

// Retire leases synchronously before publishing a change to subscribers.
func (s *Store) refreshDashboardWatchesLocked() {
	for ch, w := range s.dashboardWatches {
		if _, err := s.dashboardLocked(w); err != nil {
			close(ch)
			delete(s.dashboardWatches, ch)
		}
	}
}

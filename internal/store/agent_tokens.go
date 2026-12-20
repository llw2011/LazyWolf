package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"lazywolf/internal/servicecheck"
)

// Agent access tokens (console-issued credentials for cloud agents).
// They live in state.json (schema v6; optional allowlists are schema v7).
// Only the SHA-256 of the plaintext
// token is stored; the secret is returned once at creation and is never
// written to state, logs, or list APIs.
//
// Tokens are high-entropy random values, so SHA-256 is used (the same
// construction as claim link tokens). The admin password remains argon2id.

const (
	// AgentTokenPrefix marks issued secrets so they are recognizable.
	AgentTokenPrefix = "lw_"
	// ScopeRead only grants visibility of devices, published apps and grants.
	ScopeRead = "read"
	// ScopeInvite allows creating a pending device and issuing a family invite.
	ScopeInvite = "invite"
	// ScopeControl allows listing published apps and grants, and adding or
	// removing grants for those already published apps. It does not allow
	// revoking family devices, changing settings or the admin password, or
	// publishing new app targets on the LAN.
	ScopeControl = "control"
	// Audit and shared files are explicit opt-ins. Never infer them from
	// old read or control credentials when loading an existing installation.
	ScopeAudit             = "audit"
	ScopeFilesRead         = "files_read"
	ScopeFilesWrite        = "files_write" // includes reading files and proposing folders
	ScopeServiceStatus     = "service_status"
	ScopeDashboardSnapshot = "dashboard_snapshot"

	// Explicit app ranges apply to ordinary apps only. An omitted range
	// keeps the legacy intersection of service and folder allowlists.
	AppAccessAll      = "all"
	AppAccessSelected = "selected"
	AppAccessNone     = "none"

	DefaultAgentTokenTTL       = 90 * 24 * time.Hour
	DefaultInviteAgentTokenTTL = 7 * 24 * time.Hour
	MinAgentTokenTTL           = time.Hour
	MaxAgentTokenTTL           = 365 * 24 * time.Hour
	maxAgentTokens             = 32
	agentTokenPrefixLen        = 10 // "lw_" + 7 characters of the secret
	agentTokenRawLen           = 32
)

// agentTokenEncoding is the canonical spelling of the random part of an
// agent token: base64url without padding, decoded strictly, so each secret
// has exactly one valid form (same rule as console session and claim tokens).
var agentTokenEncoding = base64.RawURLEncoding.Strict()

var (
	ErrTokenUnknown            = errors.New("agent token: unknown")
	ErrTokenExpired            = errors.New("agent token: expired")
	ErrTokenRevoked            = errors.New("agent token: revoked")
	ErrTokenPermissionsChanged = errors.New("agent token: permissions changed")
)

// AgentToken is one durable, revocable access credential. TokenHash is the
// hex SHA-256 of the plaintext secret and must never be served to clients.
type AgentToken struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Scopes    []string   `json:"scopes"`
	TokenHash string     `json:"token_hash"`
	Prefix    string     `json:"prefix"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	// Empty DeviceIDs allows all devices. Only legacy tokens may include
	// folder IDs in ServiceIDs. In that case both lists limit file access.
	DeviceIDs  []string `json:"device_ids,omitempty"`
	AppAccess  string   `json:"app_access,omitempty"`
	ServiceIDs []string `json:"service_ids,omitempty"`
	// Empty FolderIDs applies file scopes to current and future folders
	// within the device range and any legacy service restriction.
	FolderIDs []string `json:"folder_ids,omitempty"`
	// Every entry names one device/service pair. An empty list grants nothing.
	ServiceChecks []string `json:"service_checks,omitempty"`
	// Each snapshot approval binds a registered dashboard to its reviewed
	// target and certificate policy. No other scope or allowlist implies it.
	DashboardChecks []string `json:"dashboard_checks,omitempty"`
	// Set on permission edits to distinguish even change-and-restore.
	PermissionsRevision string `json:"permissions_revision,omitempty"`
}

// AppAccessInput reserves the zero value for an omitted field. Neither a
// damaged state file nor an API request may reset "none" via null, an empty
// string or a second occurrence of the field.
type AppAccessInput string

func (a *AppAccessInput) UnmarshalJSON(data []byte) error {
	var mode string
	if *a != "" || json.Unmarshal(data, &mode) != nil {
		return errors.New("invalid app_access")
	}
	switch mode {
	case AppAccessAll, AppAccessSelected, AppAccessNone:
		*a = AppAccessInput(mode)
		return nil
	default:
		return errors.New("invalid app_access")
	}
}

// UnmarshalJSON keeps decodeState's strict field checks inside the token
// while distinguishing legacy omission from an invalid explicit value.
func (t *AgentToken) UnmarshalJSON(data []byte) error {
	type plainToken AgentToken
	var record struct {
		plainToken
		AppAccess       AppAccessInput       `json:"app_access"`
		DashboardChecks DashboardChecksInput `json:"dashboard_checks"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&record); err != nil {
		return err
	}
	*t = AgentToken(record.plainToken)
	t.AppAccess = string(record.AppAccess)
	t.DashboardChecks = record.DashboardChecks
	return nil
}

// AgentTokenStatus is derived from timestamps; it is not stored.
type AgentTokenStatus string

const (
	AgentTokenActive    AgentTokenStatus = "active"
	AgentTokenSuspended AgentTokenStatus = "suspended"
	AgentTokenExpired   AgentTokenStatus = "expired"
	AgentTokenRevoked   AgentTokenStatus = "revoked"
)

// Status returns the token's state at now.
func (t AgentToken) Status(now time.Time) AgentTokenStatus {
	switch {
	case t.RevokedAt != nil:
		return AgentTokenRevoked
	case !now.Before(t.ExpiresAt):
		return AgentTokenExpired
	case t.Prefix == policyPrefix:
		return AgentTokenSuspended
	}
	return AgentTokenActive
}

// HasScope reports whether t includes scope.
func (t AgentToken) HasScope(scope string) bool {
	return slices.Contains(t.Scopes, scope)
}

// AllowsDevice reports whether t may see or change grants for id.
// A token with no device allowlist is unrestricted.
func (t AgentToken) AllowsDevice(id string) bool {
	if len(t.DeviceIDs) == 0 {
		return true
	}
	return slices.Contains(t.DeviceIDs, id)
}

func (t AgentToken) validAppAccess() bool {
	switch t.AppAccess {
	case "":
		return true
	case AppAccessAll, AppAccessNone:
		return len(t.ServiceIDs) == 0
	case AppAccessSelected:
		return len(t.ServiceIDs) != 0
	default:
		return false
	}
}

// AllowsAllApps reports whether the ordinary app range is unrestricted.
func (t AgentToken) AllowsAllApps() bool {
	return (t.AppAccess == "" || t.AppAccess == AppAccessAll) && len(t.ServiceIDs) == 0
}

// AllowsService checks the ordinary app range. Call AllowsFolder for folders.
func (t AgentToken) AllowsService(id string) bool {
	return t.AllowsAllApps() ||
		((t.AppAccess == "" || t.AppAccess == AppAccessSelected) && slices.Contains(t.ServiceIDs, id))
}

func (t AgentToken) AllowsCheck(device, service string) bool {
	return t.HasScope(ScopeServiceStatus) && t.AllowsDevice(device) &&
		servicecheck.Known(service) && slices.Contains(t.ServiceChecks, device+"/"+service)
}

func (t AgentToken) validateChecks() error {
	if t.HasScope(ScopeServiceStatus) != (len(t.ServiceChecks) != 0) {
		return fmt.Errorf("%w: select a device and a service for status checks", ErrInvalid)
	}
	seen := make(map[string]bool)
	for _, pair := range t.ServiceChecks {
		id, service, ok := strings.Cut(pair, "/")
		if !ok || !validGeneratedID(id, "dev_") || !servicecheck.Known(service) || !t.AllowsDevice(id) || seen[pair] {
			return fmt.Errorf("%w: invalid service check", ErrInvalid)
		}
		seen[pair] = true
	}
	return nil
}

// AllowsFolder applies the service allowlist only to legacy credentials.
// The caller must authenticate the token and check its lifetime first.
func (t AgentToken) AllowsFolder(sv Service, write bool) bool {
	return sv.IsFolder() && t.AllowsDevice(sv.FolderDeviceID) && t.validAppAccess() &&
		(t.AppAccess != "" || t.AllowsService(sv.ID)) &&
		(len(t.FolderIDs) == 0 || slices.Contains(t.FolderIDs, sv.ID)) &&
		(t.HasScope(ScopeFilesWrite) || (!write && t.HasScope(ScopeFilesRead)))
}

// CanProposeFolder requires unrestricted app and folder ranges: a new
// folder cannot already belong to an allowlist of existing apps.
func (t AgentToken) CanProposeFolder(deviceID string) bool {
	return deviceID != "" && t.HasScope(ScopeFilesWrite) && t.AllowsDevice(deviceID) &&
		t.AllowsAllApps() && len(t.FolderIDs) == 0
}

// PermissionVersion identifies the permission snapshot reviewed by the
// administrator. It is not a credential and never uses the token hash.
func (t AgentToken) PermissionVersion() string {
	// The canonical IDs and scopes contain neither commas nor NUL.
	fields := []string{t.ID, t.PermissionsRevision, strings.Join(t.Scopes, ","),
		strings.Join(t.DeviceIDs, ","), strings.Join(t.ServiceIDs, ","), strings.Join(t.FolderIDs, ",")}
	if len(t.ServiceChecks) > 0 {
		fields = append(fields, strings.Join(t.ServiceChecks, ","))
	}
	if len(t.DashboardChecks) > 0 {
		fields = append(fields, "dashboard_checks="+strings.Join(t.DashboardChecks, ","))
	}
	if t.AppAccess != "" {
		fields = append(fields, "app_access="+t.AppAccess)
	}
	sum := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (t AgentToken) clone() AgentToken {
	t.Scopes = slices.Clone(t.Scopes)
	t.DeviceIDs = slices.Clone(t.DeviceIDs)
	t.ServiceIDs = slices.Clone(t.ServiceIDs)
	t.FolderIDs = slices.Clone(t.FolderIDs)
	t.ServiceChecks = slices.Clone(t.ServiceChecks)
	t.DashboardChecks = slices.Clone(t.DashboardChecks)
	if t.RevokedAt != nil {
		ts := *t.RevokedAt
		t.RevokedAt = &ts
	}
	return t
}

// Public returns a copy safe to serialize to clients (no hash).
func (t AgentToken) Public() AgentToken {
	t.TokenHash = ""
	return t.clone()
}

// HashAgentToken returns the stored form of a plaintext agent token.
func HashAgentToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ValidAgentTokenFormat reports whether token is a canonically spelled secret.
func ValidAgentTokenFormat(token string) bool {
	if !strings.HasPrefix(token, AgentTokenPrefix) {
		return false
	}
	raw := token[len(AgentTokenPrefix):]
	want := agentTokenEncoding.EncodedLen(agentTokenRawLen)
	if len(raw) != want {
		return false
	}
	var buf [agentTokenRawLen]byte
	n, err := agentTokenEncoding.Decode(buf[:], []byte(raw))
	clear(buf[:])
	return err == nil && n == agentTokenRawLen
}

func issueAgentTokenSecret() (plain, prefix, hash string, err error) {
	var raw [agentTokenRawLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", "", err
	}
	plain = AgentTokenPrefix + agentTokenEncoding.EncodeToString(raw[:])
	clear(raw[:])
	if !ValidAgentTokenFormat(plain) {
		return "", "", "", errors.New("store: issued a non-canonical agent token")
	}
	prefix = plain
	if len(prefix) > agentTokenPrefixLen {
		prefix = prefix[:agentTokenPrefixLen]
	}
	return plain, prefix, HashAgentToken(plain), nil
}

func normalizeAgentScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return []string{ScopeRead}, nil
	}
	seen := map[string]bool{}
	order := [...]string{ScopeRead, ScopeInvite, ScopeControl, ScopeAudit, ScopeFilesRead, ScopeFilesWrite, ScopeServiceStatus, ScopeDashboardSnapshot}
	for _, sc := range scopes {
		sc = strings.TrimSpace(sc)
		if sc == "" {
			continue
		}
		if !slices.Contains(order[:], sc) {
			return nil, fmt.Errorf("%w: unknown token scope %q", ErrInvalid, sc)
		}
		seen[sc] = true
	}
	var out []string
	for _, sc := range order {
		if seen[sc] {
			out = append(out, sc)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: token must include a scope", ErrInvalid)
	}
	return out, nil
}

func normalizeTokenAllowlist(kind, prefix string, ids []string, exists map[string]bool) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if !validGeneratedID(id, prefix) {
			return nil, fmt.Errorf("%w: invalid %s id", ErrInvalid, kind)
		}
		if exists != nil && !exists[id] {
			return nil, fmt.Errorf("%w: unknown %s", ErrInvalid, kind)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func (st *State) withAgentPermissions(t AgentToken, scopes, deviceIDs, serviceIDs, folderIDs []string, appAccess string, checks, dashboards []string) (AgentToken, error) {
	// A legacy editor cannot represent "no apps" or independent folders.
	// Losing the mode could silently grant all apps on an unrelated edit.
	if t.AppAccess != "" && appAccess == "" {
		return AgentToken{}, fmt.Errorf("%w: app access must be specified", ErrInvalid)
	}
	t.AppAccess = appAccess
	var err error
	t.Scopes, err = normalizeAgentScopes(scopes)
	if err != nil {
		return AgentToken{}, err
	}
	devExists := map[string]bool{}
	for _, d := range st.Devices {
		devExists[d.ID] = true
	}
	svcExists := map[string]bool{}
	for _, sv := range st.Services {
		svcExists[sv.ID] = t.AppAccess == "" || !sv.IsFolder()
	}
	t.DeviceIDs, err = normalizeTokenAllowlist("device", "dev_", deviceIDs, devExists)
	if err != nil {
		return AgentToken{}, err
	}
	t.ServiceIDs, err = normalizeTokenAllowlist("service", "svc_", serviceIDs, svcExists)
	if err != nil {
		return AgentToken{}, err
	}
	if !t.validAppAccess() {
		return AgentToken{}, fmt.Errorf("%w: invalid app access or selection", ErrInvalid)
	}
	t.DashboardChecks = slices.Clone(dashboards)
	if err := st.validateDashboardChecks(t, false); err != nil {
		return AgentToken{}, err
	}
	t.ServiceChecks = slices.Clone(checks)
	if err := t.validateChecks(); err != nil {
		return AgentToken{}, err
	}
	for _, pair := range checks {
		id, _, _ := strings.Cut(pair, "/")
		if i := st.deviceIndex(id); i < 0 || st.Devices[i].Status != StatusActive {
			return AgentToken{}, fmt.Errorf("%w: service checks require an active device", ErrInvalid)
		}
	}
	if len(t.ServiceIDs) > 0 && len(t.Scopes) == 1 && t.Scopes[0] == ScopeInvite {
		return AgentToken{}, fmt.Errorf("%w: invitations cannot be limited by application", ErrInvalid)
	}
	// Build the choices from the proposed scopes and outer limits, not
	// the old folder selection. Never widen either limit to fit a folder.
	t.FolderIDs = nil
	// A restricted "all folders" choice must not silently grant future
	// access when every existing folder belongs to a different provider.
	// Only validate edits, never invalidate a token on device removal.
	if len(folderIDs) == 0 && len(t.DeviceIDs) > 0 && (t.AppAccess != "" || len(t.ServiceIDs) == 0) &&
		(t.HasScope(ScopeFilesRead) || t.HasScope(ScopeFilesWrite)) {
		hasFolders, matches := false, false
		for _, sv := range st.Services {
			if !sv.IsFolder() {
				continue
			}
			hasFolders = true
			if t.AllowsFolder(sv, false) {
				matches = true
				break
			}
		}
		if hasFolders && !matches {
			return AgentToken{}, fmt.Errorf("%w: selected devices have no shared folders", ErrInvalid)
		}
	}
	if len(folderIDs) > 0 {
		eligible := map[string]bool{}
		for _, sv := range st.Services {
			if t.AllowsFolder(sv, false) {
				eligible[sv.ID] = true
			}
		}
		t.FolderIDs, err = normalizeTokenAllowlist("folder", "svc_", folderIDs, eligible)
		if err != nil {
			return AgentToken{}, err
		}
	}
	return t, nil
}

func defaultAgentTokenTTL(scopes []string) time.Duration {
	if slices.Contains(scopes, ScopeInvite) || slices.Contains(scopes, ScopeControl) || slices.Contains(scopes, ScopeFilesWrite) {
		return DefaultInviteAgentTokenTTL
	}
	return DefaultAgentTokenTTL
}

func normalizeAgentExpiry(now, expires time.Time, scopes []string) (time.Time, error) {
	if expires.IsZero() {
		return now.Add(defaultAgentTokenTTL(scopes)), nil
	}
	expires = expires.UTC()
	ttl := expires.Sub(now)
	if ttl < MinAgentTokenTTL || ttl > MaxAgentTokenTTL {
		return time.Time{}, fmt.Errorf("%w: token lifetime must be between 1 hour and 365 days", ErrInvalid)
	}
	return expires, nil
}

// AgentTokens returns a copy of all tokens, including expired and revoked.
func (s *Store) AgentTokens() []AgentToken {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneAgentTokens(s.st.AgentTokens)
}

// CreateAgentToken issues a new token with no device or service allowlist.
func (s *Store) CreateAgentToken(name string, scopes []string, expiresAt time.Time) (AgentToken, string, error) {
	return s.CreateAgentTokenLimited(name, scopes, expiresAt, nil, nil)
}

// CreateAgentTokenLimited issues a new token. An empty scope list defaults
// to read-only. If expiresAt is zero, read-only tokens last 90 days and
// tokens that can make changes last 7 days. An explicit expiry is honored
// for any scope. Non-empty deviceIDs or serviceIDs limit the token to those ids; empty
// lists stay unrestricted. The plaintext secret is returned only to the
// caller and is not retained.
func (s *Store) CreateAgentTokenLimited(name string, scopes []string, expiresAt time.Time, deviceIDs, serviceIDs []string) (AgentToken, string, error) {
	return s.CreateAgentTokenWithPermissions(name, scopes, expiresAt, deviceIDs, serviceIDs, nil)
}

// CreateAgentTokenWithPermissions also supports a narrower file allowlist.
func (s *Store) CreateAgentTokenWithPermissions(name string, scopes []string, expiresAt time.Time, deviceIDs, serviceIDs, folderIDs []string, checks ...string) (AgentToken, string, error) {
	return s.CreateAgentTokenWithAppAccess(name, scopes, expiresAt, deviceIDs, serviceIDs, folderIDs, "", checks...)
}

// CreateAgentTokenWithAppAccess issues a credential with independent app and
// folder selections. An empty appAccess retains the legacy selection rules.
func (s *Store) CreateAgentTokenWithAppAccess(name string, scopes []string, expiresAt time.Time, deviceIDs, serviceIDs, folderIDs []string, appAccess string, checks ...string) (AgentToken, string, error) {
	return s.CreateAgentTokenWithChecks(name, scopes, expiresAt, deviceIDs, serviceIDs, folderIDs, appAccess, checks, nil)
}

// CreateAgentTokenWithChecks issues a credential with separate service status
// and dashboard selections. Dashboard approvals must still match at commit.
func (s *Store) CreateAgentTokenWithChecks(name string, scopes []string, expiresAt time.Time, deviceIDs, serviceIDs, folderIDs []string, appAccess string, checks, dashboards []string) (AgentToken, string, error) {
	plain, prefix, hash, err := issueAgentTokenSecret()
	if err != nil {
		return AgentToken{}, "", err
	}
	var out AgentToken
	err = s.mutate(func(st *State, _ *vault) error {
		if err := validateName("token", name); err != nil {
			return err
		}
		tok, err := st.withAgentPermissions(AgentToken{}, scopes, deviceIDs, serviceIDs, folderIDs, appAccess, checks, dashboards)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		exp, err := normalizeAgentExpiry(now, expiresAt, tok.Scopes)
		if err != nil {
			return err
		}
		active := 0
		for _, t := range st.AgentTokens {
			// Restoring a missing policy can re-enable a suspended token.
			if status := t.Status(now); status == AgentTokenActive || status == AgentTokenSuspended {
				active++
			}
			if subtle.ConstantTimeCompare([]byte(t.TokenHash), []byte(hash)) == 1 {
				return fmt.Errorf("%w: token hash already used", ErrInvalid)
			}
		}
		if active >= maxAgentTokens {
			return fmt.Errorf("%w: at most %d active access tokens", ErrInvalid, maxAgentTokens)
		}
		tok.ID, tok.Name = newID("atk"), name
		tok.TokenHash, tok.Prefix = hash, prefix
		tok.CreatedAt, tok.ExpiresAt = now, exp
		st.AgentTokens = append(st.AgentTokens, tok)
		out = tok.clone()
		return nil
	})
	if err != nil {
		return AgentToken{}, "", err
	}
	return out, plain, nil
}

// RevokeAgentToken marks a token revoked. Already revoked tokens are unchanged.
func (s *Store) RevokeAgentToken(id string) (AgentToken, error) {
	var out AgentToken
	err := s.mutate(func(st *State, _ *vault) error {
		i := st.agentTokenIndex(id)
		if i < 0 {
			return fmt.Errorf("agent token %q: %w", id, ErrNotFound)
		}
		t := st.AgentTokens[i]
		if t.RevokedAt == nil {
			now := s.now().UTC()
			t.RevokedAt = &now
			st.AgentTokens[i] = t
		}
		out = t.clone()
		return nil
	})
	if err != nil {
		return AgentToken{}, err
	}
	return out, nil
}

func (st *State) activeAgentToken(id string, now time.Time) (*AgentToken, error) {
	i := st.agentTokenIndex(id)
	if i < 0 {
		return nil, ErrNotFound
	}
	t := &st.AgentTokens[i]
	switch t.Status(now) {
	case AgentTokenSuspended:
		return nil, ErrTokenPermissionsChanged
	case AgentTokenRevoked:
		return nil, ErrTokenRevoked
	case AgentTokenExpired:
		return nil, ErrTokenExpired
	}
	return t, nil
}

// mutateAuthorized serializes the final permission check with the write.
// Only the original admin entry points pass nil. Agent entry points pass
// the authenticated snapshot, including when the caller supplied a zero value.
func (s *Store) mutateAuthorized(agent *AgentToken, scope, deviceID, serviceID string, fn func(*State, *vault) error) error {
	if agent == nil {
		return s.mutate(fn)
	}
	return s.mutate(func(st *State, v *vault) error {
		if agent.ID == "" {
			return ErrTokenPermissionsChanged
		}
		current, err := st.activeAgentToken(agent.ID, s.now())
		if err != nil {
			return err
		}
		// For new devices the empty ID matches unrestricted tokens only.
		// A service allowlist limits grants, not device invitations.
		if current.PermissionVersion() != agent.PermissionVersion() || !current.HasScope(scope) ||
			!current.AllowsDevice(deviceID) || (scope == ScopeControl && !current.AllowsService(serviceID)) {
			return ErrTokenPermissionsChanged
		}
		if scope == ScopeControl && current.AppAccess != "" {
			if i := st.serviceIndex(serviceID); i >= 0 && st.Services[i].IsFolder() {
				return ErrTokenPermissionsChanged
			}
		}
		return fn(st, v)
	})
}

// UpdateAgentTokenPermissions replaces the full permission selection only
// if it is still the one the administrator reviewed. Empty ID lists mean
// unrestricted at their respective level. An empty scope set is never an
// implicit grant of read access on edit. Expiry is checked, not renewed.
func (s *Store) UpdateAgentTokenPermissions(id, expected string, scopes, deviceIDs, serviceIDs, folderIDs []string, checks ...string) (AgentToken, error) {
	return s.UpdateAgentTokenWithAppAccess(id, expected, scopes, deviceIDs, serviceIDs, folderIDs, "", checks...)
}

// UpdateAgentTokenWithAppAccess replaces the reviewed permission snapshot.
// Explicit app ranges cannot be reverted to the legacy rules.
func (s *Store) UpdateAgentTokenWithAppAccess(id, expected string, scopes, deviceIDs, serviceIDs, folderIDs []string, appAccess string, checks ...string) (AgentToken, error) {
	return s.UpdateAgentTokenWithChecks(id, expected, scopes, deviceIDs, serviceIDs, folderIDs, appAccess, checks, nil)
}

// UpdateAgentTokenWithChecks replaces all permissions, including both opt-in
// selections, only if the reviewed token version is still current.
func (s *Store) UpdateAgentTokenWithChecks(id, expected string, scopes, deviceIDs, serviceIDs, folderIDs []string, appAccess string, checks, dashboards []string) (AgentToken, error) {
	var out AgentToken
	err := s.mutate(func(st *State, _ *vault) error {
		t, err := st.activeAgentToken(id, s.now())
		if err != nil {
			return err
		}
		if expected != t.PermissionVersion() {
			return ErrTokenPermissionsChanged
		}
		if len(scopes) == 0 {
			return fmt.Errorf("%w: token must keep at least one scope", ErrInvalid)
		}
		next, err := st.withAgentPermissions(*t, scopes, deviceIDs, serviceIDs, folderIDs, appAccess, checks, dashboards)
		if err != nil {
			return err
		}
		if t.AppAccess != next.AppAccess || !slices.Equal(t.Scopes, next.Scopes) || !slices.Equal(t.DeviceIDs, next.DeviceIDs) ||
			!slices.Equal(t.ServiceIDs, next.ServiceIDs) || !slices.Equal(t.FolderIDs, next.FolderIDs) ||
			!slices.Equal(t.ServiceChecks, next.ServiceChecks) || !slices.Equal(t.DashboardChecks, next.DashboardChecks) {
			next.PermissionsRevision = newID("prm")
			*t = next
		}
		out = t.clone()
		return nil
	})
	if err != nil {
		return AgentToken{}, err
	}
	return out, nil
}

// SetAgentTokenControl adds or removes ScopeControl on an existing token
// without rotating the secret or changing expiry, name, or other scopes.
// The token must be active. Cancelling control is refused if it would
// leave the token with no remaining scope; revoke the token instead.
func (s *Store) SetAgentTokenControl(id string, enabled bool) (AgentToken, error) {
	var out AgentToken
	err := s.mutate(func(st *State, _ *vault) error {
		t, err := st.activeAgentToken(id, s.now())
		if err != nil {
			return err
		}
		has := t.HasScope(ScopeControl)
		if has == enabled {
			out = t.clone()
			return nil
		}
		var next []string
		for _, sc := range t.Scopes {
			if sc != ScopeControl {
				next = append(next, sc)
			}
		}
		if enabled {
			next = append(next, ScopeControl)
		}
		if len(next) == 0 {
			return fmt.Errorf("%w: token must keep at least one scope", ErrInvalid)
		}
		scopes, err := normalizeAgentScopes(next)
		if err != nil {
			return err
		}
		t.Scopes = scopes
		t.PermissionsRevision = newID("prm")
		out = t.clone()
		return nil
	})
	if err != nil {
		return AgentToken{}, err
	}
	return out, nil
}

// LookupAgentToken authenticates a presented plaintext secret. The secret is
// hashed immediately; the returned record never includes it. Unknown,
// expired and revoked tokens are distinct errors for the caller to collapse.
func (s *Store) LookupAgentToken(token string) (AgentToken, error) {
	if !ValidAgentTokenFormat(token) {
		return AgentToken{}, ErrTokenUnknown
	}
	hash := HashAgentToken(token)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stateUncertain {
		return AgentToken{}, ErrStateQuarantined
	}
	now := s.now().UTC()
	for _, t := range s.st.AgentTokens {
		if subtle.ConstantTimeCompare([]byte(t.TokenHash), []byte(hash)) != 1 {
			continue
		}
		switch t.Status(now) {
		case AgentTokenSuspended:
			return AgentToken{}, ErrTokenUnknown
		case AgentTokenRevoked:
			return t.Public(), ErrTokenRevoked
		case AgentTokenExpired:
			return t.Public(), ErrTokenExpired
		}
		return t.clone(), nil
	}
	return AgentToken{}, ErrTokenUnknown
}

func (st *State) agentTokenIndex(id string) int {
	for i, t := range st.AgentTokens {
		if t.ID == id {
			return i
		}
	}
	return -1
}

func cloneAgentTokens(in []AgentToken) []AgentToken {
	if in == nil {
		return []AgentToken{}
	}
	out := make([]AgentToken, len(in))
	for i, t := range in {
		out[i] = t.clone()
	}
	return out
}

func (st *State) validateAgentTokens() error {
	ids := map[string]bool{}
	hashes := map[string]bool{}
	for _, t := range st.AgentTokens {
		if t.ID == "" || ids[t.ID] {
			return fmt.Errorf("%w: duplicate or empty agent token id", ErrInvalid)
		}
		ids[t.ID] = true
		if !validGeneratedID(t.ID, "atk_") {
			return fmt.Errorf("%w: agent token id is not canonical", ErrInvalid)
		}
		if err := validateName("token", t.Name); err != nil {
			return err
		}
		scopes, err := normalizeAgentScopes(t.Scopes)
		if err != nil || !slices.Equal(scopes, t.Scopes) {
			return fmt.Errorf("%w: agent token %q has invalid scopes", ErrInvalid, t.Name)
		}
		if len(t.TokenHash) != sha256.Size*2 || !isHex(t.TokenHash) {
			return fmt.Errorf("%w: agent token %q hash is not a SHA-256 hex digest", ErrInvalid, t.Name)
		}
		if hashes[t.TokenHash] {
			return fmt.Errorf("%w: agent token hash used twice", ErrInvalid)
		}
		hashes[t.TokenHash] = true
		if t.Prefix == "" || !strings.HasPrefix(t.Prefix, AgentTokenPrefix) || len(t.Prefix) > agentTokenPrefixLen {
			return fmt.Errorf("%w: agent token %q prefix is invalid", ErrInvalid, t.Name)
		}
		if t.CreatedAt.IsZero() || t.ExpiresAt.IsZero() {
			return fmt.Errorf("%w: agent token %q is missing created_at or expires_at", ErrInvalid, t.Name)
		}
		if t.RevokedAt != nil && t.RevokedAt.Before(t.CreatedAt) {
			return fmt.Errorf("%w: agent token %q revoked_at precedes created_at", ErrInvalid, t.Name)
		}
		// Prefix must never equal a stored hash or look like a full secret
		// (full secrets are longer than the display prefix).
		if t.Prefix == t.TokenHash || ValidAgentTokenFormat(t.Prefix) {
			return fmt.Errorf("%w: agent token %q prefix must not be the secret", ErrInvalid, t.Name)
		}
		if err := validateStoredAllowlist("device", "dev_", t.DeviceIDs); err != nil {
			return fmt.Errorf("%w: agent token %q %v", ErrInvalid, t.Name, err)
		}
		if err := validateStoredAllowlist("service", "svc_", t.ServiceIDs); err != nil {
			return fmt.Errorf("%w: agent token %q %v", ErrInvalid, t.Name, err)
		}
		if err := validateStoredAllowlist("folder", "svc_", t.FolderIDs); err != nil {
			return fmt.Errorf("%w: agent token %q %v", ErrInvalid, t.Name, err)
		}
		if !t.validAppAccess() {
			return fmt.Errorf("%w: invalid app access or selection", ErrInvalid)
		}
		if t.AppAccess != "" {
			for _, id := range t.ServiceIDs {
				// Deleted apps stay pinned just like deleted folders.
				i := st.serviceIndex(id)
				if (i >= 0 && st.Services[i].IsFolder()) || slices.Contains(t.FolderIDs, id) {
					return fmt.Errorf("%w: folder in ordinary app selection", ErrInvalid)
				}
			}
		}
		// Revoking or removing a device must not widen or invalidate old tokens.
		if err := t.validateChecks(); err != nil {
			return err
		}
		if err := st.validateDashboardChecks(t, true); err != nil {
			return err
		}
		if t.PermissionsRevision != "" && !validGeneratedID(t.PermissionsRevision, "prm_") {
			return fmt.Errorf("%w: agent token has an invalid permission revision", ErrInvalid)
		}
		for _, id := range t.FolderIDs {
			// A deleted folder stays pinned to its old ID. Removing the
			// last entry here would turn a restriction into full access.
			i := st.serviceIndex(id)
			if (t.AppAccess == "" && !t.AllowsService(id)) || (!t.HasScope(ScopeFilesRead) && !t.HasScope(ScopeFilesWrite)) ||
				(i >= 0 && !t.AllowsFolder(st.Services[i], false)) {
				return fmt.Errorf("%w: agent token has an ineligible folder", ErrInvalid)
			}
		}
	}
	return nil
}

func validateStoredAllowlist(kind, prefix string, ids []string) error {
	seen := map[string]bool{}
	for _, id := range ids {
		if !validGeneratedID(id, prefix) || seen[id] {
			return fmt.Errorf("has an invalid %s allowlist", kind)
		}
		seen[id] = true
	}
	return nil
}

func validGeneratedID(id, prefix string) bool {
	if len(id) != len(prefix)+16 || !strings.HasPrefix(id, prefix) {
		return false
	}
	for _, c := range id[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

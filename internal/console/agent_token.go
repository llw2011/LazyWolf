package console

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/authguard"
	"lazywolf/internal/store"
)

// agentTokenView is the client-visible token metadata. It never includes
// the stored hash. Token is set only on the create response.
type agentTokenView struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Scopes          []string   `json:"scopes"`
	Prefix          string     `json:"prefix"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	Status          string     `json:"status"`
	Token           string     `json:"token,omitempty"`
	DeviceIDs       []string   `json:"device_ids,omitempty"`
	AppAccess       string     `json:"app_access,omitempty"`
	ServiceIDs      []string   `json:"service_ids,omitempty"`
	FolderIDs       []string   `json:"folder_ids,omitempty"`
	ServiceChecks   []string   `json:"service_checks,omitempty"`
	DashboardChecks []string   `json:"dashboard_checks,omitempty"`
	PermissionKey   string     `json:"permission_key"`
}

func viewAgentToken(t store.AgentToken, now time.Time, secret string) agentTokenView {
	return agentTokenView{
		ID:              t.ID,
		Name:            t.Name,
		Scopes:          t.Scopes,
		Prefix:          t.Prefix,
		CreatedAt:       t.CreatedAt,
		ExpiresAt:       t.ExpiresAt,
		RevokedAt:       t.RevokedAt,
		Status:          string(t.Status(now)),
		Token:           secret,
		DeviceIDs:       t.DeviceIDs,
		AppAccess:       t.AppAccess,
		ServiceIDs:      t.ServiceIDs,
		FolderIDs:       t.FolderIDs,
		ServiceChecks:   t.ServiceChecks,
		DashboardChecks: t.DashboardChecks,
		PermissionKey:   t.PermissionVersion(),
	}
}

func (s *Server) listAgentTokens(w http.ResponseWriter, _ *http.Request) {
	now := s.cfg.Now().UTC()
	list := s.st.AgentTokens()
	out := make([]agentTokenView, 0, len(list))
	for _, t := range list {
		out = append(out, viewAgentToken(t, now, ""))
	}
	writeJSON(w, http.StatusOK, out)
}

type createAgentTokenReq struct {
	Name            string                     `json:"name"`
	Scopes          []string                   `json:"scopes"`
	TTLDays         int                        `json:"ttl_days"`
	ExpiresAt       *time.Time                 `json:"expires_at"`
	DeviceIDs       []string                   `json:"device_ids"`
	AppAccess       store.AppAccessInput       `json:"app_access,omitempty"`
	ServiceIDs      []string                   `json:"service_ids"`
	FolderIDs       []string                   `json:"folder_ids"`
	ServiceChecks   []string                   `json:"service_checks"`
	DashboardChecks store.DashboardChecksInput `json:"dashboard_checks,omitempty"`
}

func (s *Server) createAgentToken(w http.ResponseWriter, r *http.Request) {
	var req createAgentTokenReq
	if !decode(w, r, &req, maxBody) {
		return
	}
	if !s.checkTargetsAvailable("", req.ServiceChecks) {
		writeErr(w, http.StatusBadRequest, "invalid", "service check provider unavailable")
		return
	}
	now := s.cfg.Now().UTC()
	var expires time.Time
	switch {
	case req.ExpiresAt != nil && !req.ExpiresAt.IsZero():
		expires = req.ExpiresAt.UTC()
	case req.TTLDays > 0:
		expires = now.Add(time.Duration(req.TTLDays) * 24 * time.Hour)
	}
	tok, secret, err := s.st.CreateAgentTokenWithChecks(req.Name, req.Scopes, expires, req.DeviceIDs, req.ServiceIDs, req.FolderIDs, string(req.AppAccess), req.ServiceChecks, req.DashboardChecks)
	if err != nil {
		s.storeErr(w, "create access token", err)
		return
	}
	auditCommitted(r, "", "", "")
	auditTokenID(r, tok.ID)
	writeJSON(w, http.StatusOK, viewAgentToken(tok, now, secret))
}

func (s *Server) revokeAgentToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok, err := s.st.RevokeAgentToken(id)
	s.finishAgentChange(w, r, tok, err)
}

// PUT replaces the complete selection. Missing/null lists must not become an
// unrestricted scope. Only an explicit [] can remove an existing restriction.
type agentPermissionsReq struct {
	PermissionKey   string                     `json:"permission_key"`
	Scopes          []string                   `json:"scopes"`
	DeviceIDs       []string                   `json:"device_ids"`
	AppAccess       store.AppAccessInput       `json:"app_access,omitempty"`
	ServiceIDs      []string                   `json:"service_ids"`
	FolderIDs       []string                   `json:"folder_ids"`
	ServiceChecks   []string                   `json:"service_checks"`
	DashboardChecks store.DashboardChecksInput `json:"dashboard_checks,omitempty"`
}

func (s *Server) updateAgentTokenPermissions(w http.ResponseWriter, r *http.Request) {
	var req agentPermissionsReq
	if !decode(w, r, &req, maxBody) {
		return
	}
	if req.PermissionKey == "" || len(req.Scopes) == 0 || req.DeviceIDs == nil || req.ServiceIDs == nil || req.FolderIDs == nil {
		writeErr(w, http.StatusBadRequest, "invalid", "需要完整的助手权限和访问范围。")
		return
	}
	if !s.checkTargetsAvailable(r.PathValue("id"), req.ServiceChecks) {
		writeErr(w, http.StatusBadRequest, "invalid", "service check provider unavailable")
		return
	}
	tok, err := s.st.UpdateAgentTokenWithChecks(r.PathValue("id"), req.PermissionKey, req.Scopes, req.DeviceIDs, req.ServiceIDs, req.FolderIDs, string(req.AppAccess), req.ServiceChecks, req.DashboardChecks)
	s.finishAgentChange(w, r, tok, err)
}

type setAgentTokenControlReq struct {
	Enabled *bool `json:"enabled"`
}

func (s *Server) setAgentTokenControl(w http.ResponseWriter, r *http.Request) {
	var req setAgentTokenControlReq
	if !decode(w, r, &req, maxBody) {
		return
	}
	if req.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "invalid", "enabled is required")
		return
	}
	id := r.PathValue("id")
	tok, err := s.st.SetAgentTokenControl(id, *req.Enabled)
	s.finishAgentChange(w, r, tok, err)
}

func (s *Server) finishAgentChange(w http.ResponseWriter, r *http.Request, tok store.AgentToken, err error) {
	var committed *store.CommittedError
	if err == nil || errors.As(err, &committed) {
		id := r.PathValue("id")
		s.folderUploads.cancel(id)
		auditTokenID(r, id)
	}
	if err != nil {
		auditStoreError(r, err, "", "", "")
		s.storeErr(w, "update access token", err)
		return
	}
	auditCommitted(r, "", "", "")
	writeJSON(w, http.StatusOK, viewAgentToken(tok, s.cfg.Now().UTC(), ""))
}

// authorizationBearer reports a Bearer credential if the request used that
// scheme. Other Authorization schemes are ignored so browser session auth
// stays unchanged.
func authorizationBearer(r *http.Request) (token string, ok bool) {
	headers := r.Header.Values("Authorization")
	for _, h := range headers {
		// Reject duplicates and proxy-combined credentials as malformed
		// Bearer requests even if a session cookie was also supplied.
		for part := range strings.SplitSeq(h, ",") {
			v := strings.TrimSpace(part)
			i := strings.IndexAny(v, " \t")
			if i < 0 {
				i = len(v)
			}
			if !strings.EqualFold(v[:i], "Bearer") {
				continue
			}
			if len(headers) != 1 || strings.Contains(h, ",") || i == len(v) || v[i] != ' ' {
				return "", true
			}
			return strings.TrimSpace(v[i+1:]), true
		}
	}
	return "", false
}

func (s *Server) authenticateBearer(token string) (store.AgentToken, error) {
	t, err := s.st.LookupAgentToken(token)
	if err != nil {
		if errors.Is(err, store.ErrStateQuarantined) {
			return store.AgentToken{}, err
		}
		// Keep the record (id only is used by the caller) for expired or
		// revoked tokens so a use can be audited without the secret.
		if errors.Is(err, store.ErrTokenExpired) || errors.Is(err, store.ErrTokenRevoked) {
			return t, err
		}
		return store.AgentToken{}, store.ErrTokenUnknown
	}
	return t, nil
}

func writeBearerUnauthorized(w http.ResponseWriter) {
	writeErr(w, http.StatusUnauthorized, "invalid_token", "token is invalid, expired, or revoked")
}

type agentAPIContextKey struct{}

// withAgentAPI marks a request as a successful Bearer agent call so
// handlers can omit LAN target addresses and apply token allowlists.
func withAgentAPI(r *http.Request, tok store.AgentToken) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), agentAPIContextKey{}, tok.Public()))
}

func agentTokenFrom(r *http.Request) (store.AgentToken, bool) {
	t, ok := r.Context().Value(agentAPIContextKey{}).(store.AgentToken)
	return t, ok
}

func isAgentAPI(r *http.Request) bool {
	_, ok := agentTokenFrom(r)
	return ok
}

// Recheck after reading a request body, generating a QR or loading the log.
// A slow call must not use privileges removed while the work was in progress.
func (s *Server) agentPermissionsCurrent(w http.ResponseWriter, r *http.Request) bool {
	before, agent := agentTokenFrom(r)
	if !agent {
		return true
	}
	secret, _ := authorizationBearer(r)
	current, err := s.authenticateBearer(secret)
	if err != nil {
		if errors.Is(err, store.ErrStateQuarantined) {
			s.storeErr(w, "authenticate access token", err)
		} else {
			writeBearerUnauthorized(w)
		}
		return false
	}
	if current.ID != before.ID || current.PermissionVersion() != before.PermissionVersion() {
		writeErr(w, http.StatusForbidden, "forbidden", "assistant permissions changed")
		return false
	}
	return true
}

// Old and new credentials use exactly their declared scopes. Audit, file
// access and invitations never follow from device or grant permissions.
func agentTokenAllows(t store.AgentToken, method, path string) bool {
	if t.HasScope(store.ScopeDashboardSnapshot) && len(t.DashboardChecks) > 0 {
		if method == http.MethodGet && path == agentDashboardsPath {
			return true
		}
		if item, ok := strings.CutPrefix(path, agentDashboardsPath+"/"); ok && method == http.MethodPost {
			id, suffix, _ := strings.Cut(item, "/")
			if suffix == "snapshot" && auditID(id, "svc_") != "" {
				for _, pair := range t.DashboardChecks {
					if strings.HasPrefix(pair, id+"/") {
						return true // The store checks the current site and issued approval.
					}
				}
			}
		}
	}
	if method == http.MethodGet {
		if id := serviceTaskDevice(path); id != "" {
			return len(serviceTaskNames(t, id)) > 0
		}
		if path == "/api/service-checks" {
			return t.HasScope(store.ScopeServiceStatus)
		}
		if pair, ok := strings.CutPrefix(path, "/api/service-checks/"); ok {
			device, service, found := strings.Cut(pair, "/")
			return found && t.AllowsCheck(device, service)
		}
		inventory := t.HasScope(store.ScopeRead) || t.HasScope(store.ScopeControl)
		switch path {
		case "/api/agent/interfaces":
			return true // Discovery is bearer-only and grants no resource access.
		case "/api/agent/invite-targets":
			return t.HasScope(store.ScopeInvite) && len(t.DeviceIDs) > 0
		case "/api/devices", "/api/services", "/api/grants":
			return inventory
		case "/api/events":
			return inventory || t.HasScope(store.ScopeInvite)
		case "/api/audit/records":
			return t.HasScope(store.ScopeAudit)
		}
		return (path == "/api/folder-apps" || isFolderReadPath(path)) &&
			(t.HasScope(store.ScopeFilesRead) || t.HasScope(store.ScopeFilesWrite))
	}
	if method == http.MethodPost && t.HasScope(store.ScopeInvite) {
		if path == "/api/devices" {
			// A new device could never match an existing device allowlist.
			return len(t.DeviceIDs) == 0
		}
		if id := claimDeviceID(path); id != "" {
			return t.AllowsDevice(id)
		}
	}
	if t.HasScope(store.ScopeControl) && (method == http.MethodPut || method == http.MethodDelete) {
		if dev, svc, ok := grantPathIDs(path); ok {
			return t.AllowsDevice(dev) && t.AllowsService(svc)
		}
	}
	return t.HasScope(store.ScopeFilesWrite) &&
		((method == http.MethodPost && path == "/api/folder-apps" && t.AllowsAllApps() && len(t.FolderIDs) == 0) || isFolderWritePath(method, path))
}

func isFolderReadPath(path string) bool {
	_, rest, ok := cutFolderApp(path)
	return ok && (rest == "/files" || rest == "/file" || rest == "/status")
}

func isFolderWritePath(method, path string) bool {
	_, rest, ok := cutFolderApp(path)
	if !ok {
		return false
	}
	switch {
	case method == http.MethodPut && (rest == "/file" || rest == "/file-parts"):
		return true
	case method == http.MethodPost && rest == "/mkdir":
		return true
	case method == http.MethodDelete && rest == "/file":
		return true
	}
	return false
}

func cutFolderApp(path string) (id, rest string, ok bool) {
	const prefix = "/api/folder-apps/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	id, rest, _ = strings.Cut(strings.TrimPrefix(path, prefix), "/")
	if auditID(id, "svc_") == "" {
		return "", "", false
	}
	if rest != "" {
		rest = "/" + rest
	}
	return id, rest, true
}

func grantPathIDs(path string) (deviceID, serviceID string, ok bool) {
	const prefix = "/api/grants/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(path, prefix)
	dev, svc, ok := strings.Cut(rest, "/")
	if !ok || auditID(dev, "dev_") == "" || auditID(svc, "svc_") == "" || strings.Contains(svc, "/") {
		return "", "", false
	}
	return dev, svc, true
}

// Legacy grant removals could succeed for a folder ID even though no grant
// existed. Do not expose these as app events or accept such changes now.
func (s *Server) agentGrantTarget(t store.AgentToken, id string) bool {
	if t.AppAccess == "" {
		return true
	}
	sv, err := s.st.Service(id)
	return err == nil && !sv.IsFolder()
}

func claimDeviceID(path string) string {
	const prefix = "/api/devices/"
	const suffix = "/claims"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return ""
	}
	id := strings.TrimPrefix(path, prefix)
	id = strings.TrimSuffix(id, suffix)
	return auditID(id, "dev_")
}

// File bytes are the request body, not a JSON envelope or multipart upload.
// Keep every other Bearer mutation subject to the JSON check.
func agentBinaryUpload(r *http.Request) bool {
	_, rest, ok := cutFolderApp(r.URL.Path)
	if !ok || (rest != "/file" && rest != "/file-parts") || r.Method != http.MethodPut || len(r.Header.Values("Content-Type")) != 1 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mediaType == "application/octet-stream"
}

func agentReadAction(method, path string) (audit.Action, bool) {
	if method != http.MethodGet {
		return "", false
	}
	if serviceTaskDevice(path) != "" {
		return audit.ActionTokenServiceStatus, true
	}
	if path == "/api/service-checks" || strings.HasPrefix(path, "/api/service-checks/") {
		return audit.ActionTokenServiceStatus, true
	}
	switch path {
	case "/api/agent/interfaces", "/api/agent/invite-targets", agentDashboardsPath:
		return audit.ActionTokenInterfaces, true
	case "/api/devices":
		return audit.ActionTokenReadDevices, true
	case "/api/audit/records":
		return audit.ActionTokenReadAudit, true
	case "/api/services":
		return audit.ActionTokenReadServices, true
	case "/api/grants":
		return audit.ActionTokenReadGrants, true
	}
	return "", false
}

// Charge only the initial credential check, never the subsequent handler or
// its permission rechecks. All local proxy traffic shares a budget; no
// forwarding header is trusted to identify a client.
func (s *Server) authenticateAgentRequest(w http.ResponseWriter, r *http.Request, token string) (store.AgentToken, bool) {
	ticket, wait := s.agentGuard.Begin(r.RemoteAddr, remoteIsLoopback(r.RemoteAddr))
	if ticket == nil {
		s.auditAnonymousAgentRejection(r, audit.ActionRateLimit)
		retryAfter(w, max(wait, time.Second))
		writeErr(w, http.StatusTooManyRequests, "throttled", "too many authentication attempts; try again later")
		return store.AgentToken{}, false
	}
	result := authguard.Abandon
	defer func() { ticket.Finish(result) }()
	if !s.st.HasAdminPassword() {
		writeErr(w, http.StatusServiceUnavailable, "setup_required",
			"no admin password is set: set it in the console over HTTPS, or stop LazyWolf, run 'lazywolf passwd', then start it again")
		return store.AgentToken{}, false
	}
	tok, err := s.authenticateBearer(token)
	if err != nil {
		if errors.Is(err, store.ErrStateQuarantined) {
			s.storeErr(w, "authenticate access token", err)
			return store.AgentToken{}, false
		}
		result = authguard.Invalid
		if tok.ID != "" {
			s.noteAgentAudit(r, tok, audit.ActionAccessDenied)
			if !hasAuditAttempt(r) {
				s.writeAgentAudit(r, tok, audit.ActionAccessDenied, audit.OutcomeDenied)
			}
		} else {
			s.auditAnonymousAgentRejection(r, audit.ActionAccessDenied)
		}
		writeBearerUnauthorized(w)
		return store.AgentToken{}, false
	}
	result = authguard.Success
	return tok, true
}

// serveAgentAPI authenticates a Bearer token and serves a scoped API call.
// A present Bearer credential never falls back to the console session cookie.
func (s *Server) serveAgentAPI(w http.ResponseWriter, r *http.Request, token string) {
	tok, ok := s.authenticateAgentRequest(w, r, token)
	if !ok {
		return
	}
	if !safeMethod(r.Method) && r.ContentLength != 0 && !isJSON(r.Header.Get("Content-Type")) && !agentBinaryUpload(r) {
		s.noteAgentAudit(r, tok, audit.ActionAccessDenied)
		writeErr(w, http.StatusUnsupportedMediaType, "content_type", "request body must be application/json")
		return
	}
	allowed := agentTokenAllows(tok, r.Method, r.URL.Path)
	if _, svc, grant := grantPathIDs(r.URL.Path); allowed && grant {
		allowed = s.agentGrantTarget(tok, svc)
	}
	if !allowed {
		s.noteAgentAudit(r, tok, audit.ActionAccessDenied)
		if !hasAuditAttempt(r) {
			s.writeAgentAudit(r, tok, audit.ActionAccessDenied, audit.OutcomeDenied)
		}
		writeErr(w, http.StatusForbidden, "forbidden", "token is not allowed to perform this action")
		return
	}
	r = withAgentAPI(r, tok)
	s.noteAgentAudit(r, tok, "")
	if hasAuditAttempt(r) {
		s.api.ServeHTTP(w, r)
		return
	}
	aw := &auditResponseWriter{ResponseWriter: w}
	s.api.ServeHTTP(aw, r)
	status := aw.status
	if status == 0 {
		status = http.StatusOK
	}
	action, ok := agentReadAction(r.Method, r.URL.Path)
	if !ok {
		// Successful GET /api/events polls are not written to the audit
		// log: a cursor API would otherwise flood it. Mutations still go
		// through beginAudit / noteAgentAudit.
		return
	}
	outcome := audit.OutcomeSuccess
	switch {
	case status >= 400 && status < 500:
		outcome = audit.OutcomeDenied
	case status >= 500:
		outcome = audit.OutcomeFailure
	}
	s.writeAgentAudit(r, tok, action, outcome)
}

func hasAuditAttempt(r *http.Request) bool {
	a, _ := r.Context().Value(auditKey{}).(*auditAttempt)
	return a != nil
}

// noteAgentAudit attaches the token id (never the secret or hash) to an
// existing beginAudit attempt, and overrides the action when set.
func (s *Server) noteAgentAudit(r *http.Request, tok store.AgentToken, action audit.Action) {
	a, _ := r.Context().Value(auditKey{}).(*auditAttempt)
	if a == nil {
		return
	}
	a.event.Actor = audit.ActorAgent
	auditTokenID(r, tok.ID)
	if action != "" {
		a.event.Action = action
	}
}

func (s *Server) writeAgentAudit(r *http.Request, tok store.AgentToken, action audit.Action, outcome audit.Outcome) {
	if s.cfg.Audit == nil {
		return
	}
	id := auditID(tok.ID, "atk_")
	if id == "" || action == "" {
		return
	}
	ev := audit.AuditEvent{
		Time:    s.cfg.Now().UTC(),
		Actor:   audit.ActorAgent,
		Action:  action,
		Outcome: outcome,
		TokenID: id,
	}
	if action == audit.ActionTokenServiceStatus {
		ev.DeviceID = serviceTaskDevice(r.URL.Path)
	}
	defer func() { _ = recover() }()
	s.cfg.Audit(ev)
}

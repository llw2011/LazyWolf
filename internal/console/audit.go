package console

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

// auditKey is private: neither a request path nor request body enters an
// audit event. Producers submit only fixed enum values and validated IDs.
type auditKey struct{}

type auditAttempt struct {
	event          audit.AuditEvent
	initialGrants  []string
	purposeDelta   store.PurposeDelta
	committed      bool
	uncertain      bool
	rateLimited    bool
	anonymousAgent bool
	redacted       uint64
}

// Anonymous agent rejections are counted by agentGuard. A failed bearer
// attempt on a mutation route must not look like a console user's action
// or allow unauthenticated callers to fill the audit log.
func (s *Server) auditAnonymousAgentRejection(r *http.Request, action audit.Action) {
	if a, _ := r.Context().Value(auditKey{}).(*auditAttempt); a != nil {
		a.anonymousAgent = true
	}
	// Save the first occurrence in each minute of activity, including GET
	// requests that have no mutation audit wrapper. The live counters include
	// all attempts. Do not pass user-controlled fields to the logger.
	if s.cfg.Audit == nil {
		return
	}
	next := &s.nextAgentAlert
	if action == audit.ActionRateLimit {
		next = &s.nextLimitAlert
	}
	now := s.cfg.Now()
	old := next.Load()
	if old > now.UnixNano() || !next.CompareAndSwap(old, now.Add(time.Minute).UnixNano()) {
		return
	}
	defer func() { _ = recover() }()
	s.cfg.Audit(audit.AuditEvent{
		Time: now.UTC(), Actor: audit.ActorAgent, Action: action, Outcome: audit.OutcomeDenied,
	})
}

// A service and its initial grants commit together. Preserve the same audit
// trail as individual grants, including a post-commit persistence failure.
func auditInitialGrants(r *http.Request, deviceIDs []string) {
	a, _ := r.Context().Value(auditKey{}).(*auditAttempt)
	if a == nil || !a.committed || (a.event.Action != audit.ActionServiceCreate && a.event.Action != audit.ActionShareApprove) {
		return
	}
	for _, id := range deviceIDs {
		if safe := auditID(id, "dev_"); safe != "" {
			a.initialGrants = append(a.initialGrants, safe)
		} else {
			a.redacted++
		}
	}
}

func auditRateLimited(r *http.Request) {
	if a, _ := r.Context().Value(auditKey{}).(*auditAttempt); a != nil {
		a.rateLimited = true
	}
}

// auditRoute recognizes only the exact, supported mutation routes. Invalid
// path components are dropped, never copied into a record. In particular,
// the claim URL is a bearer credential and is never used as an identifier.
func auditRoute(r *http.Request) (audit.AuditEvent, bool) {
	e := audit.AuditEvent{Actor: audit.ActorConsole}
	method, path := r.Method, r.URL.Path
	if strings.HasPrefix(path, claimPrefix) && (method == http.MethodPost || method == http.MethodGet || method == http.MethodHead) {
		e.Actor, e.Action = audit.ActorClaim, audit.ActionAccessDenied
		if method == http.MethodPost {
			e.Action = audit.ActionClaimDeliver
		}
		return e, true
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 2 || parts[0] != "api" {
		return e, false
	}
	switch {
	case len(parts) == 2 && parts[1] == "login" && method == http.MethodPost:
		e.Action = audit.ActionLogin
	case len(parts) == 2 && parts[1] == "setup" && method == http.MethodPost:
		e.Action = audit.ActionPasswordUpdate
	case len(parts) == 2 && parts[1] == "logout" && method == http.MethodPost:
		e.Action = audit.ActionLogout
	case path == "/api/device/shares" && method == http.MethodPost:
		e.Actor, e.Action = audit.ActorDevice, audit.ActionShareRequest
	case len(parts) == 4 && parts[1] == "share-requests" && parts[3] == "decision" && method == http.MethodPost:
		e.Action = audit.ActionShareDecide
	case path == "/api/device/purpose" && method == http.MethodPost:
		e.Actor, e.Action = audit.ActorDevice, audit.ActionPurposeRequest
	case len(parts) == 4 && parts[1] == "devices" && parts[3] == "purpose-decision" && method == http.MethodPost:
		e.Action, e.DeviceID = audit.ActionPurposeDecide, auditID(parts[2], "dev_")
	case len(parts) == 2 && parts[1] == "devices" && method == http.MethodPost:
		e.Action = audit.ActionDeviceCreate
	case len(parts) == 3 && parts[1] == "devices" && method == http.MethodPatch:
		e.Action, e.DeviceID = audit.ActionDeviceRename, auditID(parts[2], "dev_")
	case len(parts) == 3 && parts[1] == "devices" && method == http.MethodDelete:
		e.Action, e.DeviceID = audit.ActionDeviceDelete, auditID(parts[2], "dev_")
	case len(parts) == 4 && parts[1] == "devices" && parts[3] == "revoke" && method == http.MethodPost:
		e.Action, e.DeviceID = audit.ActionDeviceRevoke, auditID(parts[2], "dev_")
	case len(parts) == 4 && parts[1] == "devices" && parts[3] == "claims" && method == http.MethodPost:
		e.Action, e.DeviceID = audit.ActionClaimCreate, auditID(parts[2], "dev_")
	case len(parts) == 3 && parts[1] == "claims" && method == http.MethodDelete:
		e.Action, e.ClaimID = audit.ActionClaimRevoke, auditID(parts[2], "clm_")
	case len(parts) == 4 && parts[1] == "claims" && parts[3] == "deliver" && method == http.MethodPost:
		e.Action, e.ClaimID = audit.ActionClaimDeliver, auditID(parts[2], "clm_")
	case len(parts) == 2 && parts[1] == "services" && method == http.MethodPost:
		e.Action = audit.ActionServiceCreate
	case (len(parts) == 3 || len(parts) == 4 && (parts[3] == "browser-site" || parts[3] == "description")) && parts[1] == "services" && method == http.MethodPut:
		e.Action, e.ServiceID = audit.ActionServiceUpdate, auditID(parts[2], "svc_")
	case len(parts) == 3 && parts[1] == "services" && method == http.MethodDelete:
		e.Action, e.ServiceID = audit.ActionServiceDelete, auditID(parts[2], "svc_")
	case len(parts) == 4 && parts[1] == "grants" && (method == http.MethodPut || method == http.MethodDelete):
		e.Action = audit.ActionGrantAdd
		if method == http.MethodDelete {
			e.Action = audit.ActionGrantRemove
		}
		e.DeviceID, e.ServiceID = auditID(parts[2], "dev_"), auditID(parts[3], "svc_")
	case len(parts) == 2 && parts[1] == "settings" && method == http.MethodPut:
		e.Action = audit.ActionSettingsUpdate
	case (path == relayAdminPath || path == officialSyncPath) && method == http.MethodPost:
		e.Action = audit.ActionSettingsUpdate
	case len(parts) == 3 && parts[1] == "updates" && method == http.MethodPut:
		e.Action = audit.ActionUpdateUpload
	case len(parts) == 4 && parts[1] == "updates" && parts[3] == "publish" && method == http.MethodPost:
		e.Action = audit.ActionUpdatePublish
	case len(parts) == 4 && parts[1] == "updates" && parts[3] == "stop" && method == http.MethodPost:
		e.Action = audit.ActionUpdateStop
	case len(parts) == 2 && parts[1] == "tokens" && method == http.MethodPost:
		e.Action = audit.ActionTokenCreate
	case len(parts) == 5 && parts[1] == "agent" && parts[2] == "dashboards" && parts[4] == "snapshot" && method == http.MethodPost:
		e.Action, e.ServiceID = audit.ActionTokenDashboardSnapshot, auditID(parts[3], "svc_")
	case len(parts) == 4 && parts[1] == "tokens" && parts[3] == "revoke" && method == http.MethodPost:
		e.Action = audit.ActionTokenRevoke
	case len(parts) == 4 && parts[1] == "tokens" && parts[3] == "control" && method == http.MethodPost:
		e.Action, e.TokenID = audit.ActionTokenSetControl, auditID(parts[2], "atk_")
	case len(parts) == 4 && parts[1] == "tokens" && parts[3] == "permissions" && method == http.MethodPut:
		e.Action, e.TokenID = audit.ActionTokenPermissions, auditID(parts[2], "atk_")
	case len(parts) == 2 && parts[1] == "folder-apps" && method == http.MethodPost:
		e.Action = audit.ActionFolderCreate
	case len(parts) == 3 && parts[1] == "folder-apps" && method == http.MethodDelete:
		e.Action, e.ServiceID = audit.ActionFolderDelete, auditID(parts[2], "svc_")
	case len(parts) == 4 && parts[1] == "folder-apps" && (parts[3] == "file" || parts[3] == "file-parts") && method == http.MethodPut:
		e.Action, e.ServiceID = audit.ActionFolderWrite, auditID(parts[2], "svc_")
	case len(parts) == 4 && parts[1] == "folder-apps" && parts[3] == "mkdir" && method == http.MethodPost:
		e.Action, e.ServiceID = audit.ActionFolderMkdir, auditID(parts[2], "svc_")
	case len(parts) == 4 && parts[1] == "folder-apps" && parts[3] == "file" && method == http.MethodDelete:
		e.Action, e.ServiceID = audit.ActionFolderRemove, auditID(parts[2], "svc_")
	case len(parts) == 4 && parts[1] == "folder-proposals" && parts[3] == "confirm" && method == http.MethodPost:
		e.Action = audit.ActionFolderConfirm
	case len(parts) == 4 && parts[1] == "folder-proposals" && parts[3] == "reject" && method == http.MethodPost:
		e.Action = audit.ActionFolderReject
	default:
		return e, false
	}
	return e, true
}

func auditID(id, prefix string) string {
	if len(id) != len(prefix)+16 || !strings.HasPrefix(id, prefix) {
		return ""
	}
	for _, c := range id[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return id
}

// auditCommitted is called immediately after a state-changing store operation
// succeeds, not after serialization or a potentially interrupted response.
func auditCommitted(r *http.Request, deviceID, serviceID, claimID string) {
	a, _ := r.Context().Value(auditKey{}).(*auditAttempt)
	if a == nil {
		return
	}
	a.committed = true
	for _, entry := range []struct{ id, prefix string }{{deviceID, "dev_"}, {serviceID, "svc_"}, {claimID, "clm_"}} {
		if entry.id != "" && auditID(entry.id, entry.prefix) == "" {
			a.redacted++
		}
	}
	if id := auditID(deviceID, "dev_"); id != "" {
		a.event.DeviceID = id
	}
	if id := auditID(serviceID, "svc_"); id != "" {
		a.event.ServiceID = id
	}
	if id := auditID(claimID, "clm_"); id != "" {
		a.event.ClaimID = id
	}
}

// auditTokenID records the public access-token id on the in-flight event.
// The plaintext secret and stored hash must never be passed here.
func auditTokenID(r *http.Request, tokenID string) {
	a, _ := r.Context().Value(auditKey{}).(*auditAttempt)
	if a == nil {
		return
	}
	if id := auditID(tokenID, "atk_"); id != "" {
		a.event.TokenID = id
		return
	}
	if tokenID != "" {
		a.redacted++
	}
}

// auditStoreError distinguishes a known published mutation from a failed
// secrets-first write whose disk outcome is unknown. It never copies raw
// errors or secret material into an event.
func auditStoreError(r *http.Request, err error, deviceID, serviceID, claimID string) {
	var uncertain *store.SecretsWriteUncertainError
	var stateUncertain *store.StateWriteUncertainError
	if errors.As(err, &uncertain) || errors.As(err, &stateUncertain) {
		if a, _ := r.Context().Value(auditKey{}).(*auditAttempt); a != nil {
			a.uncertain = true
		}
		return
	}
	var committed *store.CommittedError
	if !errors.As(err, &committed) {
		return
	}
	if committed.DeviceID != "" {
		deviceID = committed.DeviceID
	}
	if committed.ServiceID != "" {
		serviceID = committed.ServiceID
	}
	if committed.ClaimID != "" {
		claimID = committed.ClaimID
	}
	auditCommitted(r, deviceID, serviceID, claimID)
	if a, _ := r.Context().Value(auditKey{}).(*auditAttempt); a != nil {
		a.event.PostCommitError = true
	}
}

type auditResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *auditResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *auditResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap preserves standard ResponseController behavior if the caller uses it.
func (w *auditResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// beginAudit tracks pre-handler rejections too, without recording URL strings
// or bodies. The caller must invoke finish once, including on panic.
func (s *Server) beginAudit(w http.ResponseWriter, r *http.Request) (http.ResponseWriter, *http.Request, func()) {
	if s.cfg.Audit == nil {
		return w, r, func() {}
	}
	event, ok := auditRoute(r)
	if !ok {
		return w, r, func() {}
	}
	attempt := &auditAttempt{event: event}
	wrapper := &auditResponseWriter{ResponseWriter: w}
	r = r.WithContext(context.WithValue(r.Context(), auditKey{}, attempt))
	return wrapper, r, func() {
		if attempt.anonymousAgent && !attempt.committed && !attempt.uncertain &&
			(wrapper.status == http.StatusUnauthorized || wrapper.status == http.StatusTooManyRequests) {
			return
		}
		if a := attempt.redacted; a != 0 {
			s.auditRedacted.Add(a)
		}
		if attempt.event.Action == audit.ActionAccessDenied && wrapper.status > 0 && wrapper.status < 400 {
			return
		}
		if wrapper.status == http.StatusAccepted && (attempt.event.Action == audit.ActionUpdateUpload ||
			(attempt.event.Action == audit.ActionFolderWrite && !attempt.committed)) {
			return // intermediate chunk, no update or file has been committed yet
		}
		if wrapper.status == http.StatusTooManyRequests {
			attempt.rateLimited = true
		}
		attempt.event.Time = s.cfg.Now().UTC()
		switch {
		case attempt.committed:
			attempt.event.Outcome = audit.OutcomeSuccess
		case attempt.uncertain:
			attempt.event.Outcome = audit.OutcomeUncertain
		case wrapper.status >= 400 && wrapper.status < 500:
			attempt.event.Outcome = audit.OutcomeDenied
		default:
			attempt.event.Outcome = audit.OutcomeFailure
		}
		// The sink is required to be nonblocking; a sink panic must not change
		// a response or undo a committed operation, especially revocation.
		defer func() { _ = recover() }()
		s.cfg.Audit(attempt.event)
		if attempt.committed && attempt.event.Action == audit.ActionPurposeApprove {
			emit := func(action audit.Action, services []string) {
				for _, sid := range services {
					e := attempt.event
					e.Action, e.ServiceID = action, auditID(sid, "svc_")
					s.cfg.Audit(e)
				}
			}
			emit(audit.ActionGrantRemove, attempt.purposeDelta.Removed)
			emit(audit.ActionGrantAdd, attempt.purposeDelta.Added)
			for _, g := range attempt.purposeDelta.Withdrawn {
				e := attempt.event
				e.Action = audit.ActionGrantRemove
				e.DeviceID, e.ServiceID = auditID(g.DeviceID, "dev_"), auditID(g.ServiceID, "svc_")
				s.cfg.Audit(e)
			}
			emit(audit.ActionServiceDelete, attempt.purposeDelta.Unpublished)
		}
		for _, id := range attempt.initialGrants {
			grant := attempt.event
			grant.Action, grant.DeviceID = audit.ActionGrantAdd, id
			s.cfg.Audit(grant)
		}
		if attempt.rateLimited {
			limited := attempt.event
			limited.Action, limited.Outcome = audit.ActionRateLimit, audit.OutcomeDenied
			s.cfg.Audit(limited)
		}
	}
}

func (s *Server) auditHealth() (health AuditHealth) {
	// Treat a broken health callback as degraded, without exposing its error.
	defer func() {
		if recover() != nil {
			health.Degraded = true
		}
		health.RedactedIDs += s.auditRedacted.Load()
		if health.Dropped > 0 || health.RedactedIDs > 0 || health.Failed {
			health.Degraded = true
		}
		health.Acknowledged = s.auditAcknowledged(health)
	}()
	if s.cfg.AuditHealth == nil {
		return health
	}
	return s.cfg.AuditHealth()
}

package console

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

// auditKey is private: neither a request path nor request body enters an
// audit event. Producers submit only fixed enum values and validated IDs.
type auditKey struct{}

type auditAttempt struct {
	event       audit.AuditEvent
	committed   bool
	uncertain   bool
	rateLimited bool
	redacted    uint64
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
	case len(parts) == 2 && parts[1] == "logout" && method == http.MethodPost:
		e.Action = audit.ActionLogout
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
	case len(parts) == 3 && parts[1] == "services" && method == http.MethodPut:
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
		if a := attempt.redacted; a != 0 {
			s.auditRedacted.Add(a)
		}
		if attempt.event.Action == audit.ActionAccessDenied && wrapper.status > 0 && wrapper.status < 400 {
			return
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
		if health.Dropped > 0 || health.RedactedIDs > 0 {
			health.Degraded = true
		}
	}()
	return s.cfg.AuditHealth()
}

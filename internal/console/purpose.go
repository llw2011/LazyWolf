package console

import (
	"errors"
	"net/http"

	"lazywolf/internal/audit"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

// The shared header parser checks the shape and rate limit only. The store
// verifies a separate device-purpose credential, never a session or read token.
func (s *Server) serveDevicePurpose(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		writeErr(w, 403, "insecure_transport", "HTTPS required")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeErr(w, 405, "method", "use GET or POST")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeErr(w, 400, "invalid_request", "invalid device purpose request")
		return
	}
	id, token, ok := s.authorizeDeviceCatalog(w, r)
	if !ok {
		return
	}
	defer clear(token[:])
	state, err := s.st.DevicePurpose(id, token)
	if err == nil && r.Method == http.MethodPost {
		if !isJSON(r.Header.Get("Content-Type")) {
			writeErr(w, 415, "content_type", "JSON required")
			return
		}
		var change devicecatalog.PurposeChange
		if !decode(w, r, &change, 1024) {
			return
		}
		if !change.Valid() {
			writeErr(w, 400, "invalid", "choose a purpose or withdraw one request")
			return
		}
		if a, _ := r.Context().Value(auditKey{}).(*auditAttempt); a != nil {
			a.event.DeviceID = id
			if change.CancelID != "" {
				a.event.Action = audit.ActionPurposeCancel
			}
		}
		state, err = s.st.ChangeDevicePurpose(id, token, change)
		if err == nil {
			auditCommitted(r, id, "", "")
		} else {
			auditStoreError(r, err, id, "", "")
		}
	}
	if errors.Is(err, store.ErrCatalogUnauthorized) {
		s.catalogLim.fail(clientIP(r), s.cfg.Now())
		s.unauthorizedDeviceCatalog(w, r)
		return
	}
	if err != nil {
		s.storeErr(w, "device purpose", err)
		return
	}
	// Older servers route all upgrades to the catalog. Let clients discover
	// purpose support before presenting a purpose bearer on the shared route.
	w.Header().Set(devicecatalog.PurposeHeader, devicecatalog.PurposeWatchHeaderValue)
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) decidePurpose(w http.ResponseWriter, r *http.Request) {
	if isAgentAPI(r) || r.Header.Get("Authorization") != "" {
		writeErr(w, 403, "forbidden", "administrator session required")
		return
	}
	var req struct {
		RequestID   string                    `json:"request_id"`
		Decision    string                    `json:"decision"`
		ServiceIDs  []string                  `json:"service_ids"`
		ServiceKeys []string                  `json:"service_keys"`
		StopSharing []store.PublicationReview `json:"stop_sharing"`
	}
	if !decode(w, r, &req, maxBody) {
		return
	}
	a, _ := r.Context().Value(auditKey{}).(*auditAttempt)
	if a != nil {
		switch req.Decision {
		case "approve":
			a.event.Action = audit.ActionPurposeApprove
		case "reject":
			a.event.Action = audit.ActionPurposeReject
		}
	}
	id := r.PathValue("id")
	delta, err := s.st.DecidePurposeWithPublications(id, req.RequestID, req.Decision, req.ServiceIDs, req.ServiceKeys, req.StopSharing)
	if a != nil {
		a.purposeDelta = delta
	}
	if err != nil {
		auditStoreError(r, err, id, "", "")
		s.storeErr(w, "decide device purpose", err)
		return
	}
	auditCommitted(r, id, "", "")
	w.WriteHeader(http.StatusNoContent)
}

package console

import (
	"errors"
	"net/http"

	"lazywolf/internal/audit"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

func (s *Server) serveDeviceShares(w http.ResponseWriter, r *http.Request, escaped bool) {
	if r.TLS == nil || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Sec-Fetch-Site")) != 0 {
		writeErr(w, 403, "device_only", "requires a secure device connection")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeErr(w, 405, "method", "use GET or POST")
		return
	}
	if escaped || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeErr(w, 400, "invalid_request", "invalid sharing request")
		return
	}
	id, token, ok := s.authorizeDeviceCatalog(w, r)
	if !ok {
		return
	}
	defer clear(token[:])
	view, err := s.st.DeviceShares(id, token)
	if err == nil && r.Method == http.MethodPost {
		if !isJSON(r.Header.Get("Content-Type")) {
			writeErr(w, 415, "content_type", "JSON required")
			return
		}
		var c devicecatalog.ShareChange
		if !decode(w, r, &c, 32<<10) {
			return
		}
		if !c.Valid() {
			writeErr(w, 400, "invalid", "invalid sharing request")
			return
		}
		if a, _ := r.Context().Value(auditKey{}).(*auditAttempt); a != nil {
			a.event.DeviceID = id
			if c.CancelID != "" {
				a.event.Action = audit.ActionShareCancel
			}
			if c.StopID != "" {
				a.event.Action = audit.ActionShareStop
			}
		}
		view, err = s.st.ChangeDeviceShares(id, token, c)
		if err == nil {
			auditCommitted(r, id, c.StopID, "")
		} else {
			auditStoreError(r, err, id, c.StopID, "")
		}
	}
	if errors.Is(err, store.ErrCatalogUnauthorized) {
		s.catalogLim.fail(clientIP(r), s.cfg.Now())
		s.unauthorizedDeviceCatalog(w, r)
		return
	}
	if err != nil {
		s.storeErr(w, "device share", err)
		return
	}
	w.Header().Set(devicecatalog.PurposeHeader, devicecatalog.ShareWatchHeaderValue)
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) listShareRequests(w http.ResponseWriter, r *http.Request) {
	if isAgentAPI(r) || len(r.Header.Values("Authorization")) != 0 {
		writeErr(w, 403, "forbidden", "administrator session required")
		return
	}
	writeJSON(w, 200, s.st.ShareRequests())
}

func (s *Server) decideShare(w http.ResponseWriter, r *http.Request) {
	if isAgentAPI(r) || len(r.Header.Values("Authorization")) != 0 {
		writeErr(w, 403, "forbidden", "administrator session required")
		return
	}
	var req struct {
		Decision  string   `json:"decision"`
		DeviceIDs []string `json:"device_ids"`
	}
	if !decode(w, r, &req, maxBody) {
		return
	}
	if a, _ := r.Context().Value(auditKey{}).(*auditAttempt); a != nil {
		switch req.Decision {
		case "approve":
			a.event.Action = audit.ActionShareApprove
		case "reject":
			a.event.Action = audit.ActionShareReject
		}
	}
	provider, service, err := s.st.DecideShare(r.PathValue("id"), req.Decision, req.DeviceIDs)
	if err != nil {
		auditStoreError(r, err, provider, service, "")
		auditInitialGrants(r, req.DeviceIDs)
		s.storeErr(w, "decide share", err)
		return
	}
	auditCommitted(r, provider, service, "")
	auditInitialGrants(r, req.DeviceIDs)
	w.WriteHeader(http.StatusNoContent)
}

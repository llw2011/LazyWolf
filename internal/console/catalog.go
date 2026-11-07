package console

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

// serveDeviceCatalog is a separate read-only authentication boundary. The
// administrator session never substitutes for the device's catalog bearer.
func (s *Server) serveDeviceCatalog(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		writeErr(w, http.StatusForbidden, "insecure_transport", "device catalog requires HTTPS")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeErr(w, http.StatusMethodNotAllowed, "method", "device catalog requires GET")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "device catalog request must have no query or body")
		return
	}
	ip, now := clientIP(r), s.cfg.Now()
	if !s.catalogLim.allow(ip, now) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusTooManyRequests, "throttled", "too many device catalog requests")
		return
	}
	unauthorized := func() {
		s.catalogLim.fail(ip, now)
		w.Header().Set("WWW-Authenticate", `Bearer realm="lazywolf-device-catalog"`)
		writeErr(w, http.StatusUnauthorized, "device_unauthorized", "device catalog authorization failed")
	}
	ids, auths := r.Header.Values(devicecatalog.DeviceHeader), r.Header.Values("Authorization")
	if len(ids) != 1 || len(auths) != 1 || !devicecatalog.ValidDeviceID(ids[0]) {
		unauthorized()
		return
	}
	encoded, ok := strings.CutPrefix(auths[0], "Bearer ")
	if !ok || len(encoded) != 43 {
		unauthorized()
		return
	}
	var token [32]byte
	defer clear(token[:])
	n, err := base64.RawURLEncoding.Strict().Decode(token[:], []byte(encoded))
	if err != nil || n != len(token) {
		unauthorized()
		return
	}
	services, err := s.st.DeviceCatalog(ids[0], token)
	if errors.Is(err, store.ErrCatalogUnauthorized) {
		unauthorized()
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "catalog_unavailable", "device catalog is unavailable")
		return
	}
	buf, err := json.Marshal(devicecatalog.Reply{Format: devicecatalog.Format, Services: services})
	if err != nil || len(buf) > devicecatalog.MaxReplySize {
		writeErr(w, http.StatusServiceUnavailable, "catalog_unavailable", "device catalog is unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf)
}

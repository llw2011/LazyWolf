package console

import (
	"net"
	"net/http"
	"strings"

	"lazywolf/internal/relaypair"
	"lazywolf/internal/store"
)

const relayAdminPath = "/api/settings/relay"

// RelayRequest.Code contains a single-use credential and is never returned.
// Address is the public device entry, not the control address in Code.
type RelayRequest struct {
	Action  string `json:"action"`
	Code    string `json:"code,omitempty"`
	Address string `json:"address,omitempty"`
}

func (RelayRequest) String() string   { return "[relay request]" }
func (RelayRequest) GoString() string { return "[relay request]" }

type RelayStatus struct {
	Address string `json:"address"`
	Online  bool   `json:"online"`
	Pending bool   `json:"pending,omitempty"`
}

// Called only behind the console session and mutation CSRF checks. A
// loopback reverse proxy does not turn a remote operator into a local one.
func (s *Server) canManageRelay(r *http.Request) bool {
	if s.cfg.RelayAdmin == nil || r.TLS == nil || !remoteIsLoopback(r.RemoteAddr) ||
		len(r.Header.Values("Authorization")) > 0 || store.NormConnectPath(s.st.Settings().ConnectPath) != store.ConnectPathEnhanced {
		return false
	}
	for name := range r.Header {
		if forwardingHeader(name) {
			return false
		}
	}
	host := normalizeHost(r.Host, true)
	ip, _, err := net.SplitHostPort(host)
	return err == nil && s.hosts[host] && net.ParseIP(ip).IsLoopback()
}

func (s *Server) manageRelay(w http.ResponseWriter, r *http.Request) {
	if !s.canManageRelay(r) {
		writeErr(w, http.StatusForbidden, "forbidden", "direct local HTTPS session required")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid relay request")
		return
	}
	var req RelayRequest
	switch r.Method {
	case http.MethodGet:
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeErr(w, http.StatusBadRequest, "bad_request", "unexpected body")
			return
		}
		req.Action = "status"
	case http.MethodPost:
		if s.st.StateUncertain() {
			writeErr(w, http.StatusServiceUnavailable, "storage_quarantined", "storage unavailable")
			return
		}
		if !decode(w, r, &req, 4096) {
			return
		}
		switch {
		case req.Action == "pair":
			address, err := relaypair.Address(req.Address)
			req.Code = strings.TrimSpace(req.Code)
			s.proxyHostsMu.Lock()
			alias := s.proxyHosts[address]
			s.proxyHostsMu.Unlock()
			if err != nil || alias || s.hosts[address] || req.Code == "" || len(req.Code) > 512 {
				writeErr(w, http.StatusBadRequest, "relay_invalid", "invalid entry address or invitation")
				return
			}
			req.Address = address
		case (req.Action == "disconnect" || req.Action == "discard") && req.Code == "" && req.Address == "":
		default:
			writeErr(w, http.StatusBadRequest, "bad_request", "invalid relay action")
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		writeErr(w, http.StatusMethodNotAllowed, "method", "use GET or POST")
		return
	}
	state, err := s.cfg.RelayAdmin(r.Context(), req)
	if err != nil {
		// Never surface errors containing an invitation or transport details.
		writeErr(w, http.StatusServiceUnavailable, "relay_"+req.Action+"_failed", "relay operation failed")
		return
	}
	if req.Action != "status" {
		auditCommitted(r, "", "", "")
	}
	writeJSON(w, http.StatusOK, state)
}

package console

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"lazywolf/internal/servicecheck"
	"lazywolf/internal/store"
)

const agentTasksPath = "/api/agent/tasks/"

func serviceTaskDevice(path string) string {
	part, ok := strings.CutPrefix(path, agentTasksPath)
	id, task, _ := strings.Cut(part, "/")
	if !ok || task != "service-status" {
		return ""
	}
	return auditID(id, "dev_")
}

func serviceTaskNames(t store.AgentToken, id string) []string {
	var selected []string
	for _, name := range servicecheck.Names() {
		if t.AllowsCheck(id, name) {
			selected = append(selected, name)
		}
	}
	return selected
}

// A client declares support on its authenticated catalog connection. It
// neither grants access nor changes the tunnel policy. Reconnects can overlap.
func (s *Server) beginCheckSession(id string) func() {
	change := func(delta int) {
		s.checkMu.Lock()
		if s.checkSessions == nil {
			s.checkSessions = make(map[string]int)
		}
		before := s.checkSessions[id]
		n := before + delta
		if n > 0 {
			s.checkSessions[id] = n
		} else {
			delete(s.checkSessions, id)
		}
		s.checkMu.Unlock()
		if (before > 0) != (n > 0) {
			s.live.Notify(statusKindPresence)
		}
	}
	change(1)
	return sync.OnceFunc(func() { change(-1) })
}

func (s *Server) checkSessionActive(id string) bool {
	s.checkMu.Lock()
	defer s.checkMu.Unlock()
	return s.checkSessions[id] > 0
}

// deviceServiceStatuses previews the selected PC for the administrator.
// Results are advisory and do not modify any grant.
func (s *Server) deviceServiceStatuses(w http.ResponseWriter, r *http.Request) {
	if isAgentAPI(r) {
		writeErr(w, http.StatusForbidden, "forbidden", "administrator session required")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeErr(w, http.StatusMethodNotAllowed, "method", "GET required")
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeErr(w, http.StatusBadRequest, "invalid_check", "no parameters accepted")
		return
	}
	id := r.PathValue("id")
	active := func() bool {
		if d, err := s.st.Device(id); err != nil || d.Status != store.StatusActive {
			writeErr(w, http.StatusNotFound, "not_found", "active device not found")
			return false
		}
		return true
	}
	if !active() {
		return
	}
	names := servicecheck.Names()
	s.serviceStates(w, r, id, names[:], 5*time.Second, func() bool {
		if !s.authed(r) {
			writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
			return false
		}
		return active()
	})
}

// An agent can request only the fixed task. The device and service pairs
// are the same ones it can already check individually. No arguments, generic
// command runner or directory credentials are sent to the PC.
func (s *Server) serviceStatusTask(w http.ResponseWriter, r *http.Request) {
	t, ok := serviceCheckAgent(w, r)
	if !ok {
		return
	}
	id := r.PathValue("device")
	names := serviceTaskNames(t, id)
	if !requestHTTPS(r) || len(names) == 0 || len(r.TransferEncoding) != 0 {
		writeErr(w, http.StatusForbidden, "forbidden", "secure service check required")
		return
	}
	current := func() bool {
		if !s.agentPermissionsCurrent(w, r) {
			return false
		}
		if d, err := s.st.Device(id); err != nil || d.Status != store.StatusActive {
			writeErr(w, http.StatusForbidden, "forbidden", "service check unavailable for this device")
			return false
		}
		return true
	}
	if current() {
		s.serviceStates(w, r, id, names, min(5*time.Second, t.ExpiresAt.Sub(s.cfg.Now())), current)
	}
}

// Keep each authorized selection and deadline scoped to this request.
// A failed check is never evidence that a service is stopped or absent.
func (s *Server) serviceStates(w http.ResponseWriter, r *http.Request, id string, names []string, limit time.Duration, current func() bool) {
	agent, task := agentTokenFrom(r)
	states := make(map[string]string, len(names))
	for _, name := range names {
		states[name] = "unknown"
	}
	known := 0
	reply := func() {
		if !current() {
			return
		}
		out := map[string]any{"states": states}
		if task {
			if known == 0 {
				writeErr(w, http.StatusBadGateway, "check_unavailable", "cannot confirm service states")
				return
			}
			out["checked_at"] = s.cfg.Now().UTC()
		}
		writeJSON(w, http.StatusOK, out)
	}
	if !s.checkSessionActive(id) || s.st.Inconsistent(id) {
		reply()
		return
	}
	// One shared deadline and one connection per preview, no queued work.
	select {
	case s.checkSlots <- struct{}{}:
		defer func() { <-s.checkSlots }()
	default:
		writeErr(w, http.StatusTooManyRequests, "busy", "too many service previews")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	if task {
		defer s.folderUploads.watch(agent.ID, agent.PermissionVersion(), cancel)()
	}
	h, err := s.newDeviceHelper(ctx, id)
	if err != nil {
		reply()
		return
	}
	defer h.client.CloseIdleConnections()
	for _, name := range names {
		if ctx.Err() != nil || !s.checkSessionActive(id) {
			break
		}
		if !current() {
			return
		}
		status, _, data, err := h.request(ctx, helperRequest{check: name})
		if err != nil || ctx.Err() != nil || status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound {
			break
		}
		if status == http.StatusOK && servicecheck.ValidState(string(data)) {
			states[name] = string(data)
			known++
		}
	}
	reply()
}

// Existing grants can be retained or removed while a PC is disconnected.
// New grants require a compatible client. The store independently validates
// the pair, the outer device limit and the edited revision.
func (s *Server) checkTargetsAvailable(tokenID string, checks []string) bool {
	if len(checks) == 0 {
		return true
	}
	var old []string
	if tokenID != "" {
		for _, t := range s.st.AgentTokens() {
			if t.ID == tokenID {
				old = t.ServiceChecks
				break
			}
		}
	}
	for _, pair := range checks {
		id, _, _ := strings.Cut(pair, "/")
		if !slices.Contains(old, pair) && !s.checkSessionActive(id) {
			return false
		}
	}
	return true
}

type serviceCheckView struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Service    string `json:"service"`
}

func serviceCheckAgent(w http.ResponseWriter, r *http.Request) (store.AgentToken, bool) {
	w.Header().Set("Cache-Control", "no-store")
	t, ok := agentTokenFrom(r)
	if !ok || !t.HasScope(store.ScopeServiceStatus) || r.Method != http.MethodGet {
		writeErr(w, http.StatusForbidden, "forbidden", "service check permission required")
		return store.AgentToken{}, false
	}
	if r.ContentLength != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeErr(w, http.StatusBadRequest, "invalid_check", "no parameters accepted")
		return store.AgentToken{}, false
	}
	return t, true
}

// List grants only. An offline PC can still be authorized. No service
// enumeration, device inventory permission or probe of the PC is involved.
func (s *Server) listServiceChecks(w http.ResponseWriter, r *http.Request) {
	t, ok := serviceCheckAgent(w, r)
	if !ok {
		return
	}
	out := make([]serviceCheckView, 0, len(t.ServiceChecks))
	for _, pair := range t.ServiceChecks {
		id, name, _ := strings.Cut(pair, "/")
		if d, err := s.st.Device(id); err == nil && d.Status == store.StatusActive && t.AllowsCheck(id, name) {
			out = append(out, serviceCheckView{id, d.Name, name})
		}
	}
	if s.agentPermissionsCurrent(w, r) {
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) queryServiceCheck(w http.ResponseWriter, r *http.Request) {
	t, ok := serviceCheckAgent(w, r)
	if !ok {
		return
	}
	id, name := r.PathValue("device"), r.PathValue("service")
	current := func() bool {
		if !s.agentPermissionsCurrent(w, r) {
			return false
		}
		if d, err := s.st.Device(id); err != nil || d.Status != store.StatusActive || !t.AllowsCheck(id, name) {
			writeErr(w, http.StatusForbidden, "forbidden", "service check unavailable for this device")
			return false
		}
		return true
	}
	ctx, cancel := context.WithTimeout(r.Context(), min(5*time.Second, t.ExpiresAt.Sub(s.cfg.Now())))
	defer cancel()
	// As with file reads, a permission edit must also stop an in-flight check.
	defer s.folderUploads.watch(t.ID, t.PermissionVersion(), cancel)()
	if !current() {
		return
	}
	status, _, body, err := s.dialDeviceHelper(ctx, id, helperRequest{check: name})
	if !current() {
		return
	}
	switch {
	case ctx.Err() != nil || err != nil:
		writeErr(w, http.StatusBadGateway, "check_unavailable", "cannot reach the device")
	case status == http.StatusUnauthorized || status == http.StatusNotFound:
		writeErr(w, http.StatusBadGateway, "check_unsupported", "check the Windows client version and connection")
	case status != http.StatusOK || !servicecheck.ValidState(string(body)):
		writeErr(w, http.StatusBadGateway, "check_failed", "service state unknown")
	default:
		writeJSON(w, http.StatusOK, map[string]any{"service": name, "state": string(body), "checked_at": s.cfg.Now().UTC()})
	}
}

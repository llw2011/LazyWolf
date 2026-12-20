package console

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"lazywolf/internal/homebrowser"
	"lazywolf/internal/store"
)

const agentDashboardsPath = "/api/agent/dashboards"

// A dashboard grant reveals neither the LAN address nor the approval digest.
// Inventory, device windows and snapshots are separate capabilities.
type agentDashboardView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (s *Server) agentDashboards(w http.ResponseWriter, r *http.Request) {
	t, ok := discoveryAgent(w, r)
	if !ok {
		return
	}
	if !requestHTTPS(r) || len(r.TransferEncoding) != 0 {
		writeErr(w, http.StatusForbidden, "forbidden", "secure connection required")
		return
	}
	out := []agentDashboardView{}
	for _, sv := range s.st.Services() {
		if t.AllowsDashboard(sv) {
			out = append(out, agentDashboardView{sv.ID, sv.Name})
		}
	}
	if s.agentPermissionsCurrent(w, r) {
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) agentDashboardSnapshot(w http.ResponseWriter, r *http.Request) {
	t, ok := agentTokenFrom(r)
	deny := func() {
		writeErr(w, http.StatusForbidden, "forbidden", "dashboard not available to this assistant")
	}
	if !ok || !requestHTTPS(r) || r.Method != http.MethodPost || !t.HasScope(store.ScopeDashboardSnapshot) {
		deny()
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeErr(w, http.StatusBadRequest, "invalid", "no parameters accepted")
		return
	}
	id := r.PathValue("id")
	grant, release, err := s.st.OpenAgentDashboard(t, id)
	if err != nil {
		deny()
		return
	}
	defer release()
	policy, err := homebrowser.NewDashboardPolicy(grant.Start)
	if err == nil {
		policy, err = policy.WithCertificateSHA256(grant.CertificateSHA256, grant.AllowExpired)
	}
	if err != nil || grant.Kind != store.KindDashboard || grant.Revoked == nil {
		deny()
		return
	}
	// Share the global window budget with devices, but reserve at most
	// one slot across ALL assistants. No queue or helper-side retries.
	slot := s.windows.reserve("agent-dashboard")
	if slot == nil {
		windowBusy(w)
		return
	}
	defer slot.release()
	budget := min(15*time.Second, t.ExpiresAt.Sub(s.cfg.Now()))
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	defer s.folderUploads.watch(t.ID, t.PermissionVersion(), cancel)()
	var data []byte
	err = homebrowser.RunSession(ctx, grant.Revoked, budget, func(live context.Context) error {
		var e error
		data, e = homebrowser.DashboardPNG(live, policy, s.openDashboard)
		return e
	})
	defer clear(data)
	if !s.agentPermissionsCurrent(w, r) {
		return
	}
	current := func() bool {
		select {
		case <-grant.Revoked:
			return false
		case <-s.closing:
			return false
		default:
			return ctx.Err() == nil && s.cfg.Now().Before(t.ExpiresAt)
		}
	}
	if !current() || err != nil {
		writeErr(w, http.StatusBadGateway, "snapshot_unavailable", "cannot load the dashboard")
		return
	}
	if sendDashboardPNG(ctx, w, grant.Revoked, data, current) {
		auditCommitted(r, "", id, "")
	}
}

// Stop a slow client even during a blocked network write. Wait for the
// deadline watcher before returning the response writer to net/http.
func sendDashboardPNG(ctx context.Context, w http.ResponseWriter, revoked <-chan struct{}, data []byte, current func() bool) bool {
	rc := http.NewResponseController(w)
	if deadline, ok := ctx.Deadline(); ok && rc.SetWriteDeadline(deadline) == nil {
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			select {
			case <-ctx.Done():
			case <-revoked:
			case <-stop:
				return
			}
			_ = rc.SetWriteDeadline(time.Now())
		}()
		defer func() {
			close(stop)
			<-done
		}()
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	// Recheck after header delivery and between writes. A short response
	// is never a complete PNG and is never recorded as a successful read.
	for len(data) > 0 {
		if !current() {
			return false
		}
		size := min(32<<10, len(data))
		if n, err := w.Write(data[:size]); err != nil || n != size {
			return false
		}
		data = data[size:]
	}
	return current() && rc.Flush() == nil && current()
}

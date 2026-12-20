package console

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"lazywolf/internal/auth"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/homebrowser/browserhost"
	"lazywolf/internal/store"
	"lazywolf/internal/version"
)

func (s *Server) handle(method, path string, public bool, h http.HandlerFunc) {
	s.routes = append(s.routes, route{method: method, path: path, public: public})
	s.api.HandleFunc(method+" "+path, h)
}

// registerAPI lists every API route. All but POST /api/login and first-run
// POST /api/setup need a session, unless a valid Bearer agent token is
// presented for the read-only routes it is scoped to. Changes go through
// the store, whose OnChange hook makes the engine Sync (peers, NIC
// addresses, live-flow cut-off).
func (s *Server) registerAPI() {
	s.handle("POST", "/api/login", true, s.login)
	s.handle("POST", "/api/setup", true, s.setup)
	s.handle("POST", "/api/logout", false, s.logout)
	s.handle("GET", "/api/session", false, s.session)

	s.handle("GET", "/api/status", false, s.status)
	s.handle("GET", statusStreamPath, false, s.statusStream)
	s.handle("GET", "/api/warnings/events", false, s.warningEvents)
	s.handle("GET", "/api/audit/records", false, s.listAuditRecords)
	s.handle("GET", "/api/audit/export", false, s.exportAuditRecords)
	s.handle("POST", "/api/audit/ack", false, s.acknowledgeAudit)

	s.handle("GET", "/api/devices", false, s.listDevices)
	s.handle("GET", "/api/devices/{id}/service-statuses", false, s.deviceServiceStatuses)
	s.handle("POST", "/api/devices", false, s.createDevice)
	s.handle("PATCH", "/api/devices/{id}", false, s.renameDevice)
	s.handle("POST", "/api/devices/{id}/purpose-decision", false, s.decidePurpose)
	s.handle("POST", "/api/devices/{id}/revoke", false, s.revokeDevice)
	s.handle("DELETE", "/api/devices/{id}", false, s.deleteDevice)
	s.handle("POST", "/api/devices/{id}/claims", false, s.createClaim)
	s.handle("GET", "/api/claims", false, s.listClaims)
	s.handle("DELETE", "/api/claims/{id}", false, s.revokeClaim)
	s.handle("POST", "/api/claims/{id}/deliver", false, s.deliverQR)

	s.handle("GET", "/api/share-requests", false, s.listShareRequests)
	s.handle("POST", "/api/share-requests/{id}/decision", false, s.decideShare)
	s.handle("GET", "/api/services", false, s.listServices)
	s.handle("POST", "/api/services", false, s.createService)
	s.handle("PUT", "/api/services/{id}", false, s.updateService)
	s.handle("PUT", "/api/services/{id}/description", false, s.updateServiceDescription)
	s.handle("PUT", "/api/services/{id}/browser-site", false, s.updateBrowserSite)
	s.handle("POST", "/api/services/{id}/check-site", false, s.checkBrowserSite)
	s.handle("DELETE", "/api/services/{id}", false, s.deleteService)

	s.handle("GET", "/api/tokens", false, s.listAgentTokens)
	s.handle("POST", "/api/tokens", false, s.createAgentToken)
	s.handle("GET", "/api/tokens/{id}/audit", false, s.listTokenAuditRecords)
	s.handle("POST", "/api/tokens/{id}/revoke", false, s.revokeAgentToken)
	s.handle("POST", "/api/tokens/{id}/control", false, s.setAgentTokenControl)
	s.handle("PUT", "/api/tokens/{id}/permissions", false, s.updateAgentTokenPermissions)
	s.handle("GET", "/api/events", false, s.listAgentEvents)

	s.handle("GET", "/api/agent/interfaces", false, s.agentInterfaces)
	s.handle("GET", agentDashboardsPath, false, s.agentDashboards)
	s.handle("GET", agentTasksPath+"{device}/service-status", false, s.serviceStatusTask)
	s.handle("POST", agentDashboardsPath+"/{id}/snapshot", false, s.agentDashboardSnapshot)
	s.handle("GET", "/api/agent/invite-targets", false, s.agentInviteTargets)
	s.handle("GET", "/api/service-checks", false, s.listServiceChecks)
	s.handle("GET", "/api/service-checks/{device}/{service}", false, s.queryServiceCheck)
	s.handle("GET", "/api/folder-apps", false, s.listFolderApps)
	s.handle("POST", "/api/folder-apps", false, s.createFolderApp)
	s.handle("DELETE", "/api/folder-apps/{id}", false, s.deleteFolderApp)
	s.handle("GET", "/api/folder-apps/{id}/status", false, s.folderStatus)
	s.handle("GET", "/api/folder-apps/{id}/files", false, s.listFolderFiles)
	s.handle("GET", "/api/folder-apps/{id}/file", false, s.readFolderFile)
	s.handle("PUT", "/api/folder-apps/{id}/file", false, s.writeFolderFile)
	s.handle("PUT", "/api/folder-apps/{id}/file-parts", false, s.writeFolderPart)
	s.handle("POST", "/api/folder-apps/{id}/mkdir", false, s.mkdirFolder)
	s.handle("DELETE", "/api/folder-apps/{id}/file", false, s.removeFolderFile)
	s.handle("GET", "/api/folder-proposals", false, s.listFolderProposals)
	s.handle("POST", "/api/folder-proposals/{id}/confirm", false, s.confirmFolderProposal)
	s.handle("POST", "/api/folder-proposals/{id}/reject", false, s.rejectFolderProposal)

	s.handle("GET", "/api/grants", false, s.listGrants)
	s.handle("PUT", "/api/grants/{device}/{service}", false, s.addGrant)
	s.handle("DELETE", "/api/grants/{device}/{service}", false, s.removeGrant)

	s.handle("GET", "/api/settings", false, s.getSettings)
	s.handle("PUT", "/api/settings", false, s.putSettings)
	s.handle("GET", relayAdminPath, false, s.manageRelay)
	s.handle("POST", relayAdminPath, false, s.manageRelay)
	s.handle("GET", adminUpdatesPath, false, s.listUpdates)
	s.handle("GET", officialSyncPath, false, s.officialSettings)
	s.handle("POST", officialSyncPath, false, s.officialSettings)
	s.handle("GET", officialEventsPath, false, s.officialEvents)
	s.handle("PUT", adminUpdatesPath+"/{product}", false, s.uploadUpdate)
	s.handle("DELETE", adminUpdatesPath+"/{product}", false, s.cancelUpdate)
	s.handle("POST", adminUpdatesPath+"/{product}/publish", false, s.publishUpdate)
	s.handle("POST", adminUpdatesPath+"/{product}/stop", false, s.stopUpdate)
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeErr(w http.ResponseWriter, code int, kind, msg string) {
	writeJSON(w, code, apiError{Error: kind, Message: msg})
}

// decode reads a JSON body strictly (size-limited, unknown fields
// rejected). Errors never echo body content.
func decode(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.Decode(new(any)) != io.EOF {
		err = errors.New("trailing data")
	}
	if err != nil {
		msg := "request body is not valid JSON for this endpoint"
		var te *json.UnmarshalTypeError
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &te) && te.Field != "":
			msg = "field " + strconv.Quote(te.Field) + " has the wrong type or is out of range"
		case errors.As(err, &mbe):
			msg = "request body too large"
		}
		writeErr(w, http.StatusBadRequest, "bad_request", msg)
		return false
	}
	return true
}

// storeErr maps store errors. Store messages carry names, IDs and
// addresses only, never key material.
func (s *Server) storeErr(w http.ResponseWriter, op string, err error) {
	var uncertain *store.SecretsWriteUncertainError
	var stateUncertain *store.StateWriteUncertainError
	if errors.As(err, &uncertain) || errors.As(err, &stateUncertain) {
		s.cfg.Logf("console: %s: secrets write outcome uncertain: %v", op, err)
		writeErr(w, http.StatusInternalServerError, "write_uncertain", "the storage outcome is uncertain; stop making changes and do not retry; back up data, stop the service and ask the administrator to inspect it")
		return
	}
	if errors.Is(err, store.ErrStateQuarantined) {
		writeErr(w, http.StatusServiceUnavailable, "storage_quarantined", "storage is quarantined; do not retry; back up data, stop the service and ask the administrator to inspect it")
		return
	}
	var committed *store.CommittedError
	if errors.As(err, &committed) {
		s.cfg.Logf("console: %s: post-commit persistence failed: %v", op, err)
		if op == "deliver claim" {
			writeErr(w, http.StatusInternalServerError, "claim_post_commit_error", "the claim was used but the configuration was not delivered; revoke the device before adding it again")
		} else if op == "create claim" {
			writeErr(w, http.StatusInternalServerError, "claim_creation_post_commit_error", "the claim was created but its link was not delivered; refresh and issue a new claim")
		} else {
			writeErr(w, http.StatusInternalServerError, "post_commit_error", "the operation took effect, but a later persistence step failed; check server status and refresh before retrying")
		}
		return
	}
	switch {
	case errors.Is(err, store.ErrTokenPermissionsChanged), errors.Is(err, store.ErrTokenExpired), errors.Is(err, store.ErrTokenRevoked):
		writeErr(w, http.StatusConflict, "permissions_changed", "助手授权已更改或失效，请刷新后重新查看。")
	case errors.Is(err, store.ErrShareConflict):
		writeErr(w, 409, "share_conflict", "申请已变更或应用已存在，请重新确认。")
	case errors.Is(err, store.ErrShareOffline):
		writeErr(w, 409, "share_offline", "请先让提供应用的电脑连接懒狼。")
	case errors.Is(err, store.ErrShareRecipients):
		writeErr(w, 400, "share_recipients", "请重新选择接收设备。正在申请切换用途的设备需先完成审批。")
	case errors.Is(err, store.ErrPurposeConflict):
		writeErr(w, 409, "purpose_conflict", err.Error())
	case errors.Is(err, store.ErrPurposeMode):
		writeErr(w, 409, "purpose_mode", err.Error())
	case errors.Is(err, store.ErrPurposeProvider):
		writeErr(w, 409, "purpose_provider", err.Error())
	case errors.Is(err, store.ErrPurposeGrants):
		writeErr(w, 400, "purpose_grants", err.Error())
	case errors.Is(err, store.ErrPurposeScope):
		writeErr(w, 409, "purpose_scope", "请先将提供应用的电脑切换为「访问与共享」。接收设备无需切换。")
	case errors.Is(err, store.ErrBrowserCapabilityUnknown):
		writeErr(w, http.StatusConflict, "browser_capability_unknown", "请先用这台设备连接懒狼，确认支持浏览器窗口后再授权。")
	case errors.Is(err, store.ErrBrowserUnsupported):
		writeErr(w, http.StatusConflict, "browser_unsupported", "这台设备的懒狼暂不支持浏览器窗口。")
	case errors.Is(err, store.ErrBrowserDynamicRequired):
		writeErr(w, http.StatusConflict, "browser_dynamic_required", "这台设备只能打开静态网页，请先更新懒狼。")
	case errors.Is(err, store.ErrDashboardRequired):
		writeErr(w, http.StatusConflict, "dashboard_required", "请先在这台设备上更新懒狼，再共享看板。")
	case errors.Is(err, store.ErrBrowserSiteChanged):
		writeErr(w, http.StatusConflict, "browser_site_changed", "网页或共享范围已更改，请重新核对。")
	case errors.Is(err, store.ErrBrowserSiteDuplicate):
		writeErr(w, http.StatusConflict, "browser_site_duplicate", "这个网页已添加，请直接管理原应用。")
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, store.ErrInvalid):
		writeErr(w, http.StatusBadRequest, "invalid", err.Error())
	case errors.Is(err, store.ErrInconsistent):
		writeErr(w, http.StatusConflict, "inconsistent", err.Error())
	case errors.Is(err, store.ErrNotRevoked):
		writeErr(w, http.StatusConflict, "not_revoked", err.Error())
	default:
		s.cfg.Logf("console: %s: %v", op, err)
		writeErr(w, http.StatusInternalServerError, "internal", op+" failed; see the LazyWolf log")
	}
}

// ---- login ----

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: requestHTTPS(r),
	})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, remember bool, verifiedHash string) bool {
	var previous string
	if c, err := r.Cookie(SessionCookie); err == nil {
		previous = c.Value
	}
	token, err := s.sess.create(previous, remember, verifiedHash)
	if errors.Is(err, errCredentialChanged) {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "admin password changed; log in again")
		return false
	}
	if err != nil {
		s.cfg.Logf("console: could not create session")
		writeErr(w, http.StatusServiceUnavailable, "session_unavailable", "could not save session; try again")
		return false
	}
	maxAge := 0
	if remember {
		maxAge = int(rememberLifetime / time.Second)
	}
	s.setCookie(w, r, token, maxAge)
	return true
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Remember bool   `json:"remember"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || req.Password == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", `body must be {"password": "..."}`)
		return
	}
	if req.Remember && !rememberAllowed(r) {
		writeErr(w, http.StatusForbidden, "insecure_transport", "remembered login requires HTTPS or localhost")
		return
	}
	ip := clientIP(r)
	// Reserve the attempt before any password work: the check and the
	// reservation are one step, so parallel requests cannot all slip past
	// the failure limit. Every refusal below is immediate.
	switch res, wait, warn := s.lim.admit(ip, s.cfg.Now()); res {
	case admitLocked:
		auditRateLimited(r)
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, "locked", "too many failed logins from this address; try again later")
		return
	case admitBusy, admitFull:
		if warn {
			s.cfg.Logf("console: WARN too many login attempts pending at once; refusing more (latest from %s)", ip)
		}
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, "busy", "too many login attempts in progress; try again shortly")
		return
	}
	if !s.verifySlot(r) { // bound concurrent argon2id work (64 MiB each)
		s.lim.release(ip, s.cfg.Now(), outcomeNone)
		retryAfter(w, time.Second)
		writeErr(w, http.StatusTooManyRequests, "busy", "too many login attempts in progress; try again shortly")
		return
	}
	pw := []byte(req.Password)
	verifiedHash := s.st.AdminPasswordHash()
	ok, err := s.checkPW(verifiedHash, pw)
	clear(pw)
	<-s.verify
	if err != nil {
		s.lim.release(ip, s.cfg.Now(), outcomeNone)
		s.cfg.Logf("console: admin password hash is unusable; run 'lazywolf passwd' again")
		writeErr(w, http.StatusInternalServerError, "internal", "login unavailable; see the LazyWolf log")
		return
	}
	if !ok {
		lock, n := s.lim.release(ip, s.cfg.Now(), outcomeFail)
		if lock > 0 {
			auditRateLimited(r)
			s.cfg.Logf("console: WARN %d failed logins from %s; locked out for %s", n, ip, lock)
		} else {
			s.cfg.Logf("console: failed login from %s", ip)
		}
		writeErr(w, http.StatusUnauthorized, "bad_password", "wrong password")
		return
	}
	s.lim.release(ip, s.cfg.Now(), outcomeOK)
	if !s.startSession(w, r, req.Remember, verifiedHash) {
		return
	}
	auditCommitted(r, "", "", "")
	s.cfg.Logf("console: admin logged in from %s", ip)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	if s.st.HasAdminPassword() {
		writeErr(w, http.StatusNotFound, "not_found", "setup is not available")
		return
	}
	if !requestHTTPS(r) {
		writeErr(w, http.StatusForbidden, "insecure_transport", "set the admin password over HTTPS")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || req.Password == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", `body must be {"password": "..."}`)
		return
	}
	ip := clientIP(r)
	switch res, wait, warn := s.lim.admit(ip, s.cfg.Now()); res {
	case admitLocked:
		auditRateLimited(r)
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, "locked", "too many failed logins from this address; try again later")
		return
	case admitBusy, admitFull:
		if warn {
			s.cfg.Logf("console: WARN too many login attempts pending at once; refusing more (latest from %s)", ip)
		}
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, "busy", "too many login attempts in progress; try again shortly")
		return
	}
	if !s.verifySlot(r) {
		s.lim.release(ip, s.cfg.Now(), outcomeNone)
		retryAfter(w, time.Second)
		writeErr(w, http.StatusTooManyRequests, "busy", "too many login attempts in progress; try again shortly")
		return
	}
	pw := []byte(req.Password)
	if err := auth.CheckPolicy(pw); err != nil {
		clear(pw)
		<-s.verify
		s.lim.release(ip, s.cfg.Now(), outcomeNone)
		writeErr(w, http.StatusBadRequest, "invalid", "password does not meet the policy")
		return
	}
	encoded, err := s.hashPW(pw, s.hashParams)
	clear(pw)
	<-s.verify
	if err != nil {
		s.lim.release(ip, s.cfg.Now(), outcomeNone)
		s.cfg.Logf("console: hashing the admin password failed")
		writeErr(w, http.StatusInternalServerError, "internal", "setup unavailable; see the LazyWolf log")
		return
	}
	err = s.st.SetAdminPasswordHashIfUnset(encoded)
	if errors.Is(err, store.ErrAdminPasswordSet) {
		s.lim.release(ip, s.cfg.Now(), outcomeNone)
		writeErr(w, http.StatusNotFound, "not_found", "setup is not available")
		return
	}
	if err != nil {
		auditStoreError(r, err, "", "", "")
		var committed *store.CommittedError
		if errors.As(err, &committed) {
			// The password is already active. Finish as a successful first login.
			s.lim.release(ip, s.cfg.Now(), outcomeOK)
			if !s.startSession(w, r, false, encoded) {
				return
			}
			s.cfg.Logf("console: admin password set from %s; a later secrets update failed", ip)
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
			return
		}
		s.lim.release(ip, s.cfg.Now(), outcomeNone)
		s.storeErr(w, "set admin password", err)
		return
	}
	s.lim.release(ip, s.cfg.Now(), outcomeOK)
	if !s.startSession(w, r, false, encoded) {
		return
	}
	auditCommitted(r, "", "", "")
	s.cfg.Logf("console: admin password set from %s", ip)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// verifySlot takes an argon2id slot, waiting at most VerifyWait (or until
// the client goes away) so requests never queue without bound.
func (s *Server) verifySlot(r *http.Request) bool {
	select {
	case s.verify <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(s.cfg.VerifyWait)
	defer t.Stop()
	select {
	case s.verify <- struct{}{}:
		return true
	case <-t.C:
	case <-r.Context().Done():
	}
	return false
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(d.Seconds()))))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		if err := s.sess.drop(c.Value); err != nil {
			s.cfg.Logf("console: could not revoke remembered session")
			writeErr(w, http.StatusServiceUnavailable, "session_unavailable", "could not complete logout; try again")
			return
		}
	}
	s.setCookie(w, r, "", -1)
	auditCommitted(r, "", "", "")
	s.cfg.Logf("console: admin logged out (%s)", clientIP(r))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie(SessionCookie)
	idle, abs, ok := s.sess.expiry(c.Value)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "idle_expires_at": idle.UTC(), "expires_at": abs.UTC()})
}

// ---- status ----

// Runtimes predating Running are assumed active for compatibility.
func runtimeRunning(rt Runtime) bool {
	if rt == nil {
		return false
	}
	if state, ok := rt.(interface{ Running() bool }); ok {
		return state.Running()
	}
	return true
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	running := runtimeRunning(s.cfg.Runtime)
	out := map[string]any{"version": version.Version, "engine": running, "storage_uncertain": s.st.StateUncertain()}
	if s.cfg.AuditHealth != nil {
		health := s.auditHealth()
		out["audit"] = health
	} else if redacted := s.auditRedacted.Load(); redacted != 0 {
		out["audit"] = AuditHealth{Degraded: true, RedactedIDs: redacted}
	} else {
		out["audit"] = nil
	}
	devs := s.st.Devices()
	active := 0
	for _, d := range devs {
		if d.Status == store.StatusActive {
			active++
		}
	}
	out["devices_active"] = active
	s.addHomeStatus(out)
	out["services"] = len(s.st.Services())
	if s.cfg.TLS && s.cfg.TLSInfo != nil {
		out["tls"] = s.cfg.TLSInfo
	}
	if running {
		rs := s.cfg.Runtime.Status()
		hs, online := 0, 0
		for _, p := range rs.Peers {
			if p.LastHandshake != nil {
				hs++
			}
		}
		// Online devices are the active ones holding an authenticated
		// stream, matching deviceViews and the live status stream.
		for _, d := range devs {
			if d.Status == store.StatusActive && s.presence.online(d.ID) {
				online++
			}
		}
		if rs.Peers == nil {
			rs.Peers = []PeerStatus{}
		}
		out["listen_port"] = rs.ListenPort
		out["dns_upstream"] = rs.DNSUpstream
		out["peers"] = len(rs.Peers)
		out["peers_handshaked"] = hs
		out["peers_online"] = online
		out["flows"] = rs.Flows
		out["peer_list"] = rs.Peers
		if rs.RateWarnings == nil {
			rs.RateWarnings = []RateWarning{}
		}
		out["rate_warnings"] = rs.RateWarnings
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- devices ----

type deviceView struct {
	BrowserCapability string `json:"browser_capability"`
	CanPublish        bool   `json:"can_publish,omitempty"`
	CanCheckServices  bool   `json:"can_check_services,omitempty"`
	store.Device
	Inconsistent bool `json:"inconsistent,omitempty"` // active/pending but its PSK is missing
	// For active devices the running WireGuard peer is asked on each list
	// request (no polling). Handshake times are kept in memory only, so
	// "never" means "not since LazyWolf started".
	LastHandshake   *time.Time `json:"last_handshake,omitempty"`
	NeverHandshaked bool       `json:"never_handshaked,omitempty"` // active, peer configured, no handshake since start
	Endpoint        string     `json:"endpoint,omitempty"`         // remote UDP address of the running peer, if known
	// Online is decided by the server: engine running, device active and
	// consistent, and at least one authenticated device stream open.
	Online bool `json:"online"`
}

// peerOnlineWindow bounds how long an observed handshake is treated as
// "recent" for endpoint ordering and diagnostics. Device online state is
// not derived from it: an authenticated device stream decides that.
const peerOnlineWindow = 3 * time.Minute

func handshakeOnline(at *time.Time, now time.Time) bool {
	return at != nil && !at.IsZero() && now.Sub(*at) < peerOnlineWindow
}

// deviceOnline is the authoritative online decision. A device is online
// while the server holds at least one authenticated event stream for it
// (catalog, purpose or window subscription). The engine must be running and
// the device must be active and consistent.
func deviceOnline(status store.DeviceStatus, inconsistent, engineRunning, streaming bool) bool {
	if !engineRunning || inconsistent || status != store.StatusActive {
		return false
	}
	return streaming
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	out := s.deviceViews()
	if tok, ok := agentTokenFrom(r); ok {
		filtered := make([]deviceView, 0, len(out))
		for _, v := range out {
			if tok.AllowsDevice(v.ID) {
				v.Endpoint = ""
				v.CanCheckServices = false
				v.PurposeRequest = devicecatalog.PurposeRequest{}
				v.PurposeResult = ""
				filtered = append(filtered, v)
			}
		}
		if !s.agentPermissionsCurrent(w, r) {
			return
		}
		out = filtered
	}
	writeJSON(w, http.StatusOK, out)
}

type nameReq struct {
	Name string `json:"name"`
}

func (s *Server) createDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		Purpose string `json:"purpose"`
	}
	if !decode(w, r, &req, maxBody) {
		return
	}
	if claimuri.LooksLikeClaim(req.Name) {
		writeErr(w, http.StatusBadRequest, "invalid", claimuri.NotA("a device name"))
		return
	}
	if req.Purpose == "" {
		req.Purpose = devicecatalog.PurposeHome
	}
	var d store.Device
	var err error
	if tok, agent := agentTokenFrom(r); agent {
		d, err = s.st.AddDeviceForPurposeAsAgent(req.Name, req.Purpose, tok)
	} else {
		d, err = s.st.AddDeviceForPurpose(req.Name, req.Purpose)
	}
	if err != nil {
		auditStoreError(r, err, "", "", "")
		s.storeErr(w, "create device", err)
		return
	}
	auditCommitted(r, d.ID, "", "")
	s.cfg.Logf("console: device %q added (pending, %s)", d.Name, d.TunnelIP)
	writeJSON(w, http.StatusCreated, deviceView{Device: d, BrowserCapability: s.st.BrowserCapability(d.ID)})
}

func (s *Server) renameDevice(w http.ResponseWriter, r *http.Request) {
	var req nameReq
	if !decode(w, r, &req, maxBody) {
		return
	}
	if claimuri.LooksLikeClaim(req.Name) {
		writeErr(w, http.StatusBadRequest, "invalid", claimuri.NotA("a device name"))
		return
	}
	id := r.PathValue("id")
	if err := s.st.RenameDevice(id, req.Name); err != nil {
		auditStoreError(r, err, id, "", "")
		s.storeErr(w, "rename device", err)
		return
	}
	auditCommitted(r, id, "", "")
	d, _ := s.st.Device(id)
	s.cfg.Logf("console: device %s renamed to %q", id, d.Name)
	writeJSON(w, http.StatusOK, deviceView{Device: d, BrowserCapability: s.st.BrowserCapability(id), Inconsistent: s.st.Inconsistent(id)})
}

func (s *Server) revokeDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.st.RevokeDevice(id); err != nil {
		auditStoreError(r, err, id, "", "")
		s.storeErr(w, "revoke device", err)
		return
	}
	auditCommitted(r, id, "", "")
	d, _ := s.st.Device(id)
	s.cfg.Logf("console: device %q revoked", d.Name)
	writeJSON(w, http.StatusOK, deviceView{Device: d, BrowserCapability: s.st.BrowserCapability(id)})
}

// deleteDevice permanently removes a revoked device (409 not_revoked
// otherwise). Its grants and claims go with it; its tunnel IP and public
// key stay retired in a tombstone (store.DeleteDevice).
func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	t, err := s.st.DeleteDevice(r.PathValue("id"))
	if err != nil {
		auditStoreError(r, err, r.PathValue("id"), "", "")
		s.storeErr(w, "delete device", err)
		return
	}
	auditCommitted(r, t.ID, "", "")
	s.cfg.Logf("console: device %q (%s, %s) deleted; its address and key stay retired", t.Name, t.ID, t.TunnelIP.Addr())
	w.WriteHeader(http.StatusNoContent)
}

// ---- services ----

type serviceReq struct {
	Kind         string      `json:"kind,omitempty"`
	Name         string      `json:"name"`
	Description  *string     `json:"description"` // nil on older clients keeps the stored summary
	VirtualIP    netip.Addr  `json:"virtual_ip"`  // optional: "" = allocate (create) / keep (update)
	Port         uint16      `json:"port"`
	Proto        store.Proto `json:"proto"`
	TargetHost   string      `json:"target_host"`
	TargetPort   uint16      `json:"target_port"`
	HTTPCompat   bool        `json:"http_compat"`
	LoginProtect *bool       `json:"login_protect"` // true, false or null (auto)
}

func (q serviceReq) service(id string) store.Service {
	description := ""
	if q.Description != nil {
		description = *q.Description
	}
	return store.Service{ID: id, Kind: q.Kind, Name: q.Name, Description: description, VirtualIP: q.VirtualIP, Port: q.Port, Proto: q.Proto,
		TargetHost: q.TargetHost, TargetPort: q.TargetPort, HTTPCompat: q.HTTPCompat, LoginProtect: q.LoginProtect}
}

type serviceView struct {
	store.Service
	HomeTarget  bool   `json:"home_target,omitempty"`
	ApprovalKey string `json:"approval_key,omitempty"`
	// A device address remains reserved after deletion. Retain the canonical
	// address in the admin view so it never becomes a generic LAN target.
	ProviderIP      string `json:"provider_ip,omitempty"`
	HTTPCompat      bool   `json:"http_compat"`   // always show the default too
	LoginProtect    *bool  `json:"login_protect"` // shadows the embedded omitempty field: always present
	StrictRateLimit bool   `json:"strict_rate_limit"`
	StrictAuto      bool   `json:"strict_rate_limit_auto"` // decided by target port, not login_protect
}

func (s *Server) view(sv store.Service) serviceView {
	on, auto := sv.LoginProtected(s.cfg.IsLocal(sv.TargetHost))
	v := serviceView{Service: sv, ApprovalKey: sv.ApprovalKey(), HTTPCompat: sv.HTTPCompat, LoginProtect: sv.LoginProtect, StrictRateLimit: on, StrictAuto: auto}
	if ip := store.TargetIP(sv.TargetHost); ip.IsValid() && s.st.Settings().DeviceCIDR.Contains(ip) {
		v.ProviderIP = ip.String()
	} else if !sv.IsFolder() {
		v.HomeTarget = s.cfg.IsLocal(sv.TargetHost) || store.TargetIP(sv.TargetHost).IsLoopback()
	}
	return v
}

// agentServiceView is the Bearer/agent form of a service: the published
// tunnel address stays, but LAN target_host / target_port are omitted.
type agentServiceView struct {
	ID              string      `json:"id"`
	Name            string      `json:"name"`
	VirtualIP       netip.Addr  `json:"virtual_ip"`
	Port            uint16      `json:"port"`
	Proto           store.Proto `json:"proto"`
	Kind            string      `json:"kind,omitempty"`
	FolderDeviceID  string      `json:"folder_device_id,omitempty"`
	HTTPCompat      bool        `json:"http_compat"`
	LoginProtect    *bool       `json:"login_protect"`
	StrictRateLimit bool        `json:"strict_rate_limit"`
	StrictAuto      bool        `json:"strict_rate_limit_auto"`
}

func toAgentServiceView(v serviceView) agentServiceView {
	return agentServiceView{
		ID: v.ID, Name: v.Name, VirtualIP: v.VirtualIP, Port: v.Port, Proto: v.Proto,
		Kind: v.Kind, FolderDeviceID: v.FolderDeviceID,
		HTTPCompat: v.HTTPCompat, LoginProtect: v.LoginProtect,
		StrictRateLimit: v.StrictRateLimit, StrictAuto: v.StrictAuto,
	}
}

func agentCanSeeService(tok store.AgentToken, sv store.Service) bool {
	if sv.IsFolder() {
		return tok.AllowsFolder(sv, false)
	}
	return tok.AllowsService(sv.ID)
}

func (s *Server) listServices(w http.ResponseWriter, r *http.Request) {
	svcs := s.st.Services()
	if tok, ok := agentTokenFrom(r); ok {
		agent := make([]agentServiceView, 0, len(svcs))
		for _, sv := range svcs {
			if agentCanSeeService(tok, sv) {
				agent = append(agent, toAgentServiceView(s.view(sv)))
			}
		}
		if s.agentPermissionsCurrent(w, r) {
			writeJSON(w, http.StatusOK, agent)
		}
		return
	}
	out := make([]serviceView, 0, len(svcs))
	for _, sv := range svcs {
		out = append(out, s.view(sv))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createService(w http.ResponseWriter, r *http.Request) {
	s.publishService(w, r, browserhost.Available)
}

func (s *Server) publishService(w http.ResponseWriter, r *http.Request, available func() bool) {
	// Keep publication and its initial grants session-only and create-only.
	// Updating service settings must never replace the recipient list.
	var req struct {
		serviceReq
		BrowserHTTPS        bool              `json:"browser_https"`
		BrowserCertSHA256   string            `json:"browser_cert_sha256"`
		BrowserAllowExpired bool              `json:"browser_allow_expired"`
		ProviderDeviceID    string            `json:"provider_device_id"`
		DeviceIDs           []string          `json:"device_ids"`
		CheckWeb            bool              `json:"check_web"` // ordinary websites share the generic TCP service format
		PurposeRequests     map[string]string `json:"purpose_requests"`
	}
	if !decode(w, r, &req, maxBody) {
		return
	}
	draft := req.service("")
	draft.BrowserHTTPS, draft.BrowserCertSHA256, draft.BrowserAllowExpired = req.BrowserHTTPS, req.BrowserCertSHA256, req.BrowserAllowExpired
	if !draft.IsBrowser() && (req.BrowserHTTPS || req.BrowserCertSHA256 != "" || req.BrowserAllowExpired) {
		s.storeErr(w, "invalid website settings", store.ErrInvalid)
		return
	}
	if draft.IsBrowser() && (!s.cfg.TLS || !available()) {
		writeErr(w, http.StatusServiceUnavailable, "browser_unavailable", "home browser unavailable")
		return
	}
	if draft.IsBrowser() || req.CheckWeb {
		if req.ProviderDeviceID != "" {
			writeErr(w, http.StatusBadRequest, "invalid", "expected a home host website")
			return
		}
		if !s.validateWebsite(w, r, &draft, "") {
			return
		}
	}
	if req.PurposeRequests == nil && (draft.IsBrowser() || req.CheckWeb) {
		req.PurposeRequests = map[string]string{}
	}
	sv, err := s.st.AddReviewedService(draft, req.ProviderDeviceID, req.DeviceIDs, req.PurposeRequests)
	if err != nil {
		auditStoreError(r, err, "", "", "")
		auditInitialGrants(r, req.DeviceIDs)
		s.storeErr(w, "create service", err)
		return
	}
	auditCommitted(r, "", sv.ID, "")
	auditInitialGrants(r, req.DeviceIDs)
	s.cfg.Logf("console: service %q added (%s:%d/%s -> %s:%d)", sv.Name, sv.VirtualIP, sv.Port, sv.Proto, sv.TargetHost, sv.TargetPort)
	writeJSON(w, http.StatusCreated, s.view(sv))
}

func (s *Server) updateService(w http.ResponseWriter, r *http.Request) {
	var req serviceReq
	if !decode(w, r, &req, maxBody) {
		return
	}
	draft := req.service(r.PathValue("id"))
	if req.Description == nil {
		if old, err := s.st.Service(draft.ID); err == nil {
			draft.Description = old.Description
		}
	}
	sv, err := s.st.UpdateService(draft)
	if err != nil {
		auditStoreError(r, err, "", r.PathValue("id"), "")
		s.storeErr(w, "update service", err)
		return
	}
	auditCommitted(r, "", sv.ID, "")
	s.cfg.Logf("console: service %q updated (%s:%d/%s -> %s:%d)", sv.Name, sv.VirtualIP, sv.Port, sv.Proto, sv.TargetHost, sv.TargetPort)
	writeJSON(w, http.StatusOK, s.view(sv))
}

func (s *Server) updateServiceDescription(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Description string `json:"description"`
	}
	if !decode(w, r, &req, maxBody) {
		return
	}
	sv, err := s.st.SetServiceDescription(r.PathValue("id"), req.Description)
	if err != nil {
		auditStoreError(r, err, "", r.PathValue("id"), "")
		s.storeErr(w, "update service description", err)
		return
	}
	auditCommitted(r, "", sv.ID, "")
	s.cfg.Logf("console: service %q description updated", sv.Name)
	writeJSON(w, http.StatusOK, s.view(sv))
}

func (s *Server) deleteService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sv, _ := s.st.Service(id)
	if err := s.st.DeleteService(id); err != nil {
		auditStoreError(r, err, "", id, "")
		s.storeErr(w, "delete service", err)
		return
	}
	auditCommitted(r, "", id, "")
	s.cfg.Logf("console: service %q deleted", sv.Name)
	w.WriteHeader(http.StatusNoContent)
}

// ---- grants ----

func (s *Server) listGrants(w http.ResponseWriter, r *http.Request) {
	g := s.st.Grants()
	if g == nil {
		g = []store.Grant{}
	}
	if tok, ok := agentTokenFrom(r); ok {
		filtered := make([]store.Grant, 0, len(g))
		for _, grant := range g {
			if tok.AllowsDevice(grant.DeviceID) && tok.AllowsService(grant.ServiceID) {
				filtered = append(filtered, grant)
			}
		}
		if !s.agentPermissionsCurrent(w, r) {
			return
		}
		g = filtered
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) addGrant(w http.ResponseWriter, r *http.Request) {
	dev, svc := r.PathValue("device"), r.PathValue("service")
	var err error
	if tok, agent := agentTokenFrom(r); agent {
		err = s.st.AddGrantAsAgent(dev, svc, tok)
	} else {
		var review struct {
			ApprovalKey string `json:"approval_key"`
		}
		if r.ContentLength != 0 && !decode(w, r, &review, 512) {
			return
		}
		err = s.st.AddConsoleGrant(dev, svc, review.ApprovalKey)
	}
	if err != nil {
		auditStoreError(r, err, dev, svc, "")
		s.storeErr(w, "add grant", err)
		return
	}
	auditCommitted(r, dev, svc, "")
	s.cfg.Logf("console: grant added %s -> %s", dev, svc)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) removeGrant(w http.ResponseWriter, r *http.Request) {
	dev, svc := r.PathValue("device"), r.PathValue("service")
	var err error
	if tok, agent := agentTokenFrom(r); agent {
		err = s.st.RemoveGrantAsAgent(dev, svc, tok)
	} else {
		err = s.st.RemoveGrant(dev, svc)
	}
	if err != nil {
		auditStoreError(r, err, dev, svc, "")
		s.storeErr(w, "remove grant", err)
		return
	}
	auditCommitted(r, dev, svc, "")
	s.cfg.Logf("console: grant removed %s -> %s", dev, svc)
	w.WriteHeader(http.StatusNoContent)
}

// ---- settings ----

// settingsView shows the saved settings, the ones the engine runs with,
// and which saved fields wait for a restart. The list is derived from the
// two on every read, so it stays until the restart that applies it.
type settingsView struct {
	Saved             store.Settings `json:"saved"`
	Running           store.Settings `json:"running"`
	PendingRestart    []string       `json:"pending_restart"`
	SuggestedEndpoint string         `json:"suggested_endpoint,omitempty"`
	SuggestedUnique   bool           `json:"suggested_endpoint_unique"`
	RelayAdmin        bool           `json:"relay_admin,omitempty"`
	RelayInvites      bool           `json:"relay_invites,omitempty"`
}

func (s *Server) settingsView() settingsView {
	v := settingsView{Saved: s.st.Settings(), Running: s.running0, PendingRestart: []string{}}
	if runtimeRunning(s.cfg.Runtime) {
		v.Running = s.cfg.Runtime.RunningSettings()
	}
	// Used only when a device config is issued, so they apply at once.
	v.Running.Endpoint, v.Running.ClaimTTLMinutes, v.Running.ConnectPath = v.Saved.Endpoint, v.Saved.ClaimTTLMinutes, v.Saved.ConnectPath
	add := func(name string, differ bool) {
		if differ {
			v.PendingRestart = append(v.PendingRestart, name)
		}
	}
	add("listen_port", v.Saved.ListenPort != v.Running.ListenPort)
	add("mtu", v.Saved.MTU != v.Running.MTU)
	add("device_cidr", v.Saved.DeviceCIDR != v.Running.DeviceCIDR)
	add("service_cidr", v.Saved.ServiceCIDR != v.Running.ServiceCIDR)
	add("relay_mode", normRelayMode(v.Saved.RelayMode) != normRelayMode(v.Running.RelayMode))
	add("relay_listen", v.Saved.RelayListen != v.Running.RelayListen)
	add("relay_url", v.Saved.RelayURL != v.Running.RelayURL)
	add("relay_spki_sha256", v.Saved.RelaySPKISHA256 != v.Running.RelaySPKISHA256)
	if ep, unique := s.preferredConnectEndpoint(); ep != "" {
		v.SuggestedEndpoint = ep
		v.SuggestedUnique = unique
	}
	return v
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	v := s.settingsView()
	v.RelayAdmin = s.canManageRelay(r)
	v.RelayInvites = s.relayInvites()
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		store.Settings
		RelaySecret string `json:"relay_secret,omitempty"`
	}
	if !decode(w, r, &body, maxBody) {
		return
	}
	var secret []byte
	if body.RelaySecret != "" {
		raw, err := hex.DecodeString(body.RelaySecret)
		defer clear(raw)
		if err != nil || len(raw) != store.RelayHELLOSecretSize {
			writeErr(w, http.StatusBadRequest, "invalid", "relay_secret must be 64 hex digits")
			return
		}
		secret = raw
	}
	if err := s.st.UpdateConsoleSettings(body.Settings, secret); err != nil {
		auditStoreError(r, err, "", "", "")
		s.storeErr(w, "update settings", err)
		return
	}
	auditCommitted(r, "", "", "")
	v := s.settingsView()
	v.RelayAdmin = s.canManageRelay(r)
	v.RelayInvites = s.relayInvites()
	s.cfg.Logf("console: settings saved; pending restart: %v", v.PendingRestart)
	writeJSON(w, http.StatusOK, v)
}

func normRelayMode(m string) string {
	if m == "" {
		return "off"
	}
	return m
}

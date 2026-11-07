package console

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/store"
	"lazywolf/internal/version"
)

func (s *Server) handle(method, path string, public bool, h http.HandlerFunc) {
	s.routes = append(s.routes, route{method: method, path: path, public: public})
	s.api.HandleFunc(method+" "+path, h)
}

// registerAPI lists every API route. All but POST /api/login need a
// session. Changes go through the store, whose OnChange hook makes the
// engine Sync (peers, NIC addresses, live-flow cut-off).
func (s *Server) registerAPI() {
	s.handle("POST", "/api/login", true, s.login)
	s.handle("POST", "/api/logout", false, s.logout)
	s.handle("GET", "/api/session", false, s.session)

	s.handle("GET", "/api/status", false, s.status)
	s.handle("GET", "/api/warnings/events", false, s.warningEvents)

	s.handle("GET", "/api/devices", false, s.listDevices)
	s.handle("POST", "/api/devices", false, s.createDevice)
	s.handle("PATCH", "/api/devices/{id}", false, s.renameDevice)
	s.handle("POST", "/api/devices/{id}/revoke", false, s.revokeDevice)
	s.handle("DELETE", "/api/devices/{id}", false, s.deleteDevice)
	s.handle("POST", "/api/devices/{id}/claims", false, s.createClaim)
	s.handle("GET", "/api/claims", false, s.listClaims)
	s.handle("DELETE", "/api/claims/{id}", false, s.revokeClaim)
	s.handle("POST", "/api/claims/{id}/deliver", false, s.deliverQR)

	s.handle("GET", "/api/services", false, s.listServices)
	s.handle("POST", "/api/services", false, s.createService)
	s.handle("PUT", "/api/services/{id}", false, s.updateService)
	s.handle("DELETE", "/api/services/{id}", false, s.deleteService)

	s.handle("GET", "/api/grants", false, s.listGrants)
	s.handle("PUT", "/api/grants/{device}/{service}", false, s.addGrant)
	s.handle("DELETE", "/api/grants/{device}/{service}", false, s.removeGrant)

	s.handle("GET", "/api/settings", false, s.getSettings)
	s.handle("PUT", "/api/settings", false, s.putSettings)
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
	if err == nil && dec.More() {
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
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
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
	ok, err := s.checkPW(s.st.AdminPasswordHash(), pw)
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
	if c, err := r.Cookie(SessionCookie); err == nil {
		s.sess.drop(c.Value) // never keep a pre-login token
	}
	s.setCookie(w, r, s.sess.create(), 0)
	auditCommitted(r, "", "", "")
	s.cfg.Logf("console: admin logged in from %s", ip)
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
		s.sess.drop(c.Value)
	}
	s.setCookie(w, r, "", -1)
	auditCommitted(r, "", "", "")
	s.cfg.Logf("console: admin logged out (%s)", clientIP(r))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie(SessionCookie)
	idle, abs, _ := s.sess.expiry(c.Value)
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
	out["services"] = len(s.st.Services())
	if s.cfg.TLS && s.cfg.TLSInfo != nil {
		out["tls"] = s.cfg.TLSInfo
	}
	if running {
		rs := s.cfg.Runtime.Status()
		now := s.cfg.Now()
		hs, online := 0, 0
		for _, p := range rs.Peers {
			if p.LastHandshake != nil {
				hs++
				if now.Sub(*p.LastHandshake) < 3*time.Minute { // WireGuard rekeys every 2 min while in use
					online++
				}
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
	store.Device
	Inconsistent bool `json:"inconsistent,omitempty"` // active/pending but its PSK is missing
	// For active devices the running WireGuard peer is asked on each list
	// request (no polling). Handshake times are kept in memory only, so
	// "never" means "not since LazyWolf started".
	LastHandshake   *time.Time `json:"last_handshake,omitempty"`
	NeverHandshaked bool       `json:"never_handshaked,omitempty"` // active, peer configured, no handshake since start
	Endpoint        string     `json:"endpoint,omitempty"`         // remote UDP address of the running peer, if known
}

func (s *Server) listDevices(w http.ResponseWriter, _ *http.Request) {
	devs := s.st.Devices()
	var peers map[string]PeerStatus
	for _, d := range devs {
		if d.Status == store.StatusActive && s.cfg.Runtime != nil {
			st := s.cfg.Runtime.Status()
			peers = make(map[string]PeerStatus, len(st.Peers))
			for _, p := range st.Peers {
				peers[p.DeviceID] = p
			}
			break
		}
	}
	out := make([]deviceView, 0, len(devs))
	for _, d := range devs {
		v := deviceView{Device: d, Inconsistent: s.st.Inconsistent(d.ID)}
		if p, ok := peers[d.ID]; ok && d.Status == store.StatusActive {
			// A device missing from the running peers (not synced yet,
			// engine stopped) is not flagged: nothing is known about it.
			v.LastHandshake = p.LastHandshake
			v.NeverHandshaked = p.LastHandshake == nil
			v.Endpoint = p.Endpoint
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

type nameReq struct {
	Name string `json:"name"`
}

func (s *Server) createDevice(w http.ResponseWriter, r *http.Request) {
	var req nameReq
	if !decode(w, r, &req, maxBody) {
		return
	}
	if claimuri.LooksLikeClaim(req.Name) {
		writeErr(w, http.StatusBadRequest, "invalid", claimuri.NotA("a device name"))
		return
	}
	d, err := s.st.AddDevice(req.Name)
	if err != nil {
		auditStoreError(r, err, "", "", "")
		s.storeErr(w, "create device", err)
		return
	}
	auditCommitted(r, d.ID, "", "")
	s.cfg.Logf("console: device %q added (pending, %s)", d.Name, d.TunnelIP)
	writeJSON(w, http.StatusCreated, deviceView{Device: d})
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
	writeJSON(w, http.StatusOK, deviceView{Device: d, Inconsistent: s.st.Inconsistent(id)})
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
	writeJSON(w, http.StatusOK, deviceView{Device: d})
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
	Name         string      `json:"name"`
	VirtualIP    netip.Addr  `json:"virtual_ip"` // optional: "" = allocate (create) / keep (update)
	Port         uint16      `json:"port"`
	Proto        store.Proto `json:"proto"`
	TargetHost   string      `json:"target_host"`
	TargetPort   uint16      `json:"target_port"`
	HTTPCompat   bool        `json:"http_compat"`
	LoginProtect *bool       `json:"login_protect"` // true, false or null (auto)
}

func (q serviceReq) service(id string) store.Service {
	return store.Service{ID: id, Name: q.Name, VirtualIP: q.VirtualIP, Port: q.Port, Proto: q.Proto,
		TargetHost: q.TargetHost, TargetPort: q.TargetPort, HTTPCompat: q.HTTPCompat, LoginProtect: q.LoginProtect}
}

type serviceView struct {
	store.Service
	HTTPCompat      bool  `json:"http_compat"`   // always show the default too
	LoginProtect    *bool `json:"login_protect"` // shadows the embedded omitempty field: always present
	StrictRateLimit bool  `json:"strict_rate_limit"`
	StrictAuto      bool  `json:"strict_rate_limit_auto"` // decided by target port, not login_protect
}

func (s *Server) view(sv store.Service) serviceView {
	on, auto := sv.LoginProtected(s.cfg.IsLocal(sv.TargetHost))
	return serviceView{Service: sv, HTTPCompat: sv.HTTPCompat, LoginProtect: sv.LoginProtect, StrictRateLimit: on, StrictAuto: auto}
}

func (s *Server) listServices(w http.ResponseWriter, _ *http.Request) {
	svcs := s.st.Services()
	out := make([]serviceView, 0, len(svcs))
	for _, sv := range svcs {
		out = append(out, s.view(sv))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createService(w http.ResponseWriter, r *http.Request) {
	var req serviceReq
	if !decode(w, r, &req, maxBody) {
		return
	}
	sv, err := s.st.AddService(req.service(""))
	if err != nil {
		auditStoreError(r, err, "", "", "")
		s.storeErr(w, "create service", err)
		return
	}
	auditCommitted(r, "", sv.ID, "")
	s.cfg.Logf("console: service %q added (%s:%d/%s -> %s:%d)", sv.Name, sv.VirtualIP, sv.Port, sv.Proto, sv.TargetHost, sv.TargetPort)
	writeJSON(w, http.StatusCreated, s.view(sv))
}

func (s *Server) updateService(w http.ResponseWriter, r *http.Request) {
	var req serviceReq
	if !decode(w, r, &req, maxBody) {
		return
	}
	sv, err := s.st.UpdateService(req.service(r.PathValue("id")))
	if err != nil {
		auditStoreError(r, err, "", r.PathValue("id"), "")
		s.storeErr(w, "update service", err)
		return
	}
	auditCommitted(r, "", sv.ID, "")
	s.cfg.Logf("console: service %q updated (%s:%d/%s -> %s:%d)", sv.Name, sv.VirtualIP, sv.Port, sv.Proto, sv.TargetHost, sv.TargetPort)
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

func (s *Server) listGrants(w http.ResponseWriter, _ *http.Request) {
	g := s.st.Grants()
	if g == nil {
		g = []store.Grant{}
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) addGrant(w http.ResponseWriter, r *http.Request) {
	dev, svc := r.PathValue("device"), r.PathValue("service")
	if err := s.st.AddGrant(dev, svc); err != nil {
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
	if err := s.st.RemoveGrant(dev, svc); err != nil {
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
	Saved          store.Settings `json:"saved"`
	Running        store.Settings `json:"running"`
	PendingRestart []string       `json:"pending_restart"`
}

func (s *Server) settingsView() settingsView {
	v := settingsView{Saved: s.st.Settings(), Running: s.running0, PendingRestart: []string{}}
	if runtimeRunning(s.cfg.Runtime) {
		v.Running = s.cfg.Runtime.RunningSettings()
	}
	// Used only when a device config is issued, so they apply at once.
	v.Running.Endpoint, v.Running.ClaimTTLMinutes = v.Saved.Endpoint, v.Saved.ClaimTTLMinutes
	add := func(name string, differ bool) {
		if differ {
			v.PendingRestart = append(v.PendingRestart, name)
		}
	}
	add("listen_port", v.Saved.ListenPort != v.Running.ListenPort)
	add("mtu", v.Saved.MTU != v.Running.MTU)
	add("device_cidr", v.Saved.DeviceCIDR != v.Running.DeviceCIDR)
	add("service_cidr", v.Saved.ServiceCIDR != v.Running.ServiceCIDR)
	return v
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.settingsView())
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var set store.Settings
	if !decode(w, r, &set, maxBody) {
		return
	}
	if err := s.st.UpdateSettings(set); err != nil { // validated before saving
		auditStoreError(r, err, "", "", "")
		s.storeErr(w, "update settings", err)
		return
	}
	auditCommitted(r, "", "", "")
	v := s.settingsView()
	s.cfg.Logf("console: settings saved; pending restart: %v", v.PendingRestart)
	writeJSON(w, http.StatusOK, v)
}

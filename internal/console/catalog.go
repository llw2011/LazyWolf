package console

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

const (
	catalogStreamPingInterval = 25 * time.Second
	catalogStreamPongWait     = 10 * time.Second
	catalogStreamWriteTimeout = 5 * time.Second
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
	deviceID, token, ok := s.authorizeDeviceCatalog(w, r)
	if !ok {
		return
	}
	defer clear(token[:])
	browser := devicecatalog.BrowserCapability(r.Header)
	reply, err := s.buildDeviceCatalogReply(deviceID, token, r.Header.Get(devicecatalog.AppPolicyHeader) == "1", browser)
	if err != nil {
		if errors.Is(err, store.ErrCatalogUnauthorized) {
			s.catalogLim.fail(clientIP(r), s.cfg.Now())
			s.unauthorizedDeviceCatalog(w, r)
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "catalog_unavailable", "device catalog is unavailable")
		return
	}
	if r.Header.Get(devicecatalog.PurposeHeader) != "1" {
		reply.Purpose = ""
	}
	buf, err := json.Marshal(reply)
	if err != nil || len(buf) > devicecatalog.MaxReplySize {
		writeErr(w, http.StatusServiceUnavailable, "catalog_unavailable", "device catalog is unavailable")
		return
	}
	s.observeCatalogBrowser(deviceID, token, browser, r.Header)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf)
}

// A phone can also open a separate, headerless policy stream. That stream
// says nothing about its viewer. Older desktop helpers explicitly advertise
// service checks without a viewer; newer clients may advertise both.
func (s *Server) observeCatalogBrowser(id string, token [32]byte, browser devicecatalog.BrowserLevel, h http.Header) {
	defer clear(token[:])
	if browser != devicecatalog.NoWindows || h.Get(devicecatalog.ServiceCheckHeader) == "1" {
		s.st.ObserveBrowserCapability(id, token, browser)
	}
}

// serveDeviceCatalogStream pushes catalog revisions over a WebSocket using
// the same device bearer as GET /api/device/services. Peers and punchable
// endpoints are re-sent when the store or observed peer endpoints change.
// Heartbeat uses WebSocket ping/pong. A reconnect always starts with a full sync.
func (s *Server) serveDeviceCatalogStream(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		writeErr(w, http.StatusForbidden, "insecure_transport", "device catalog requires HTTPS")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeErr(w, http.StatusMethodNotAllowed, "method", "device catalog stream requires GET")
		return
	}
	deviceID, token, ok := s.authorizeDeviceCatalog(w, r)
	if !ok {
		return
	}
	defer clear(token[:])
	// Confirm the bearer can read the catalog before upgrading.
	if _, err := s.st.DeviceCatalog(deviceID, token); errors.Is(err, store.ErrCatalogUnauthorized) {
		s.unauthorizedDeviceCatalog(w, r)
		return
	} else if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "catalog_unavailable", "device catalog is unavailable")
		return
	}
	updates, unsubscribe := s.catalogLive.Subscribe()
	if updates == nil {
		writeErr(w, http.StatusServiceUnavailable, "busy", "catalog stream capacity reached")
		return
	}
	defer unsubscribe()
	ws, err := acceptWebSocket(w, r)
	if err != nil {
		if err == errWSNotUpgrade {
			writeErr(w, http.StatusUpgradeRequired, "upgrade_required", "use the WebSocket device catalog stream")
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "streaming unavailable")
		return
	}
	defer ws.Close()
	// The authenticated stream itself is the presence signal: open marks the
	// device online, and the deferred close marks it offline as soon as the
	// socket ends. No handshake-age window or timer is involved.
	s.streamOpened(deviceID)
	defer s.streamClosed(deviceID)
	browser := devicecatalog.BrowserCapability(r.Header)
	s.observeCatalogBrowser(deviceID, token, browser, r.Header)
	if r.Header.Get(devicecatalog.ServiceCheckHeader) == "1" {
		defer s.beginCheckSession(deviceID)()
	}
	policy := r.Header.Get(devicecatalog.AppPolicyHeader) == "1"
	if policy {
		defer s.st.BeginAppSession(deviceID)()
	}

	writeJSON := func(v any) error {
		body, err := json.Marshal(v)
		if err != nil {
			return err
		}
		return ws.WriteTextUntil(body, time.Now().Add(catalogStreamWriteTimeout))
	}
	rev := s.catalogLive.Revision()
	if err := writeJSON(map[string]any{"type": "hello", "revision": rev}); err != nil {
		return
	}
	sendSync := func() error {
		reply, err := s.buildDeviceCatalogReply(deviceID, token, policy, browser)
		if err != nil {
			return err
		}
		if r.Header.Get(devicecatalog.PurposeHeader) != "1" {
			reply.Purpose = ""
		}
		return writeJSON(map[string]any{"type": "sync", "revision": reply.Revision, "catalog": reply})
	}
	// Revisions are process-local. After a restart or upgrade a matching
	// cursor may belong to a legacy snapshot with unrelated devices.
	if err := sendSync(); err != nil {
		return
	}

	incoming := make(chan string, 4)
	readErr := make(chan error, 1)
	go func() {
		for {
			_ = ws.SetReadDeadline(time.Now().Add(catalogStreamPingInterval + catalogStreamPongWait))
			op, payload, err := ws.ReadMessage()
			if err != nil {
				readErr <- err
				return
			}
			switch op {
			case 0x9:
				if err := ws.WritePongUntil(payload, time.Now().Add(catalogStreamWriteTimeout)); err != nil {
					readErr <- err
					return
				}
			case 0xA:
				select {
				case incoming <- "pong":
				default:
				}
			case 0x1:
				var msg struct {
					Type string `json:"type"`
				}
				if json.Unmarshal(payload, &msg) == nil && msg.Type == "pong" {
					select {
					case incoming <- "pong":
					default:
					}
				}
			case 0x8:
				readErr <- errWSClosed
				return
			}
		}
	}()

	ping := time.NewTicker(catalogStreamPingInterval)
	defer ping.Stop()
	for {
		select {
		case <-s.closing:
			return
		case err := <-readErr:
			_ = err
			return
		case <-incoming:
			// pong observed; read deadline is refreshed by the reader loop
		case <-ping.C:
			if err := ws.WritePing(nil); err != nil {
				return
			}
		case <-updates:
			if err := sendSync(); err != nil {
				return
			}
		}
	}
}

func (s *Server) authorizeDeviceCatalog(w http.ResponseWriter, r *http.Request) (deviceID string, token [32]byte, ok bool) {
	ip, now := clientIP(r), s.cfg.Now()
	if !s.catalogLim.allow(ip, now) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusTooManyRequests, "throttled", "too many device catalog requests")
		return "", token, false
	}
	ids, auths := r.Header.Values(devicecatalog.DeviceHeader), r.Header.Values("Authorization")
	if len(ids) != 1 || len(auths) != 1 || !devicecatalog.ValidDeviceID(ids[0]) {
		s.catalogLim.fail(ip, now)
		s.unauthorizedDeviceCatalog(w, r)
		return "", token, false
	}
	encoded, cut := strings.CutPrefix(auths[0], "Bearer ")
	if !cut || len(encoded) != 43 {
		s.catalogLim.fail(ip, now)
		s.unauthorizedDeviceCatalog(w, r)
		return "", token, false
	}
	n, err := base64.RawURLEncoding.Strict().Decode(token[:], []byte(encoded))
	if err != nil || n != len(token) {
		s.catalogLim.fail(ip, now)
		s.unauthorizedDeviceCatalog(w, r)
		return "", token, false
	}
	return ids[0], token, true
}

func (s *Server) unauthorizedDeviceCatalog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="lazywolf-device-catalog"`)
	writeErr(w, http.StatusUnauthorized, "device_unauthorized", "device catalog authorization failed")
}

func (s *Server) buildDeviceCatalogReply(deviceID string, token [32]byte, policy bool, browser devicecatalog.BrowserLevel) (devicecatalog.Reply, error) {
	// Capture the cursor first. A replay is harmless, missing a withdrawal is not.
	rev := s.catalogLive.Revision()
	reply, err := s.st.DeviceCatalogFor(deviceID, token, policy, browser)
	if err != nil {
		return devicecatalog.Reply{}, err
	}
	reply.Revision = rev
	if len(reply.Peers) > 0 {
		type observation struct {
			endpoint string
			recent   bool
		}
		observed := map[string]observation{}
		if s.cfg.Runtime != nil {
			peers := s.cfg.Runtime.Status().Peers
			now := s.cfg.Now()
			for _, peer := range peers {
				if peer.DeviceID == "" || peer.Endpoint == "" {
					continue
				}
				if ep := devicecatalog.PunchableEndpoint(peer.Endpoint); ep != "" {
					observed[peer.DeviceID] = observation{
						endpoint: ep,
						recent:   handshakeOnline(peer.LastHandshake, now) && !peer.LastHandshake.After(now),
					}
				}
			}
		}
		viewer := observed[deviceID]
		viewerLocal := punchAddrsFromEndpoints(s.punchEndpointsFor(deviceID))
		for i := range reply.Peers {
			d := &reply.Peers[i]
			peer := observed[d.ID]
			// Co-located peers hairpin to the server, so IpcGet only shows a
			// private source. Publish settings.endpoint's public host with
			// that peer's UDP port so remote devices can still punch the
			// site's WAN mapping (verified: Dynu host:clientPort delivers).
			mapped := devicecatalog.HairpinPublicCandidate(peer.endpoint, s.publicEndpointAddr())
			ordered := devicecatalog.OrderObservedPunchEndpoints(viewerLocal, s.punchEndpointsFor(d.ID),
				viewer.endpoint, peer.endpoint, mapped, viewer.recent && peer.recent)
			eps := make([]string, 0, len(ordered))
			for _, ap := range ordered {
				eps = append(eps, ap.String())
			}
			primary := ""
			if len(eps) > 0 {
				primary = eps[0]
			}
			d.Endpoint, d.Endpoints = primary, eps
		}
	}
	return reply, nil
}

// watchCatalogRevision records store and presence/endpoint changes so
// connected devices receive peer and punchable-endpoint updates without polling.
func (s *Server) watchCatalogRevision() {
	s.st.OnBrowserCapability(func(string, devicecatalog.BrowserLevel) { s.live.Notify(statusKindPresence) })
	s.st.OnChange(func() { s.catalogLive.Notify(statusKindState) })
	pr, ok := s.cfg.Runtime.(presenceRuntime)
	if !ok {
		return
	}
	ch, unsub := pr.SubscribePresence()
	if ch == nil {
		return
	}
	go func() {
		defer unsub()
		for {
			select {
			case <-s.closing:
				return
			case _, ok := <-ch:
				if !ok {
					return
				}
				s.catalogLive.Notify(statusKindPresence)
			}
		}
	}()
}

const maxPunchBody = 4 << 10

type punchEndpointsBody struct {
	Endpoints []string `json:"endpoints"`
}

// servePunchEndpoints accepts a device's local UDP candidates for hole punching.
// The same device catalog bearer authorizes the write; only that device's
// candidates are stored. Catalog stream subscribers are notified on change.
func (s *Server) servePunchEndpoints(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		writeErr(w, http.StatusForbidden, "insecure_transport", "punch endpoints require HTTPS")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeErr(w, http.StatusMethodNotAllowed, "method", "punch endpoints requires POST")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "punch endpoints request must have no query")
		return
	}
	deviceID, token, ok := s.authorizeDeviceCatalog(w, r)
	if !ok {
		return
	}
	defer clear(token[:])
	// Confirm the bearer still authorizes catalog access for this device.
	if _, err := s.st.DeviceCatalog(deviceID, token); err != nil {
		if errors.Is(err, store.ErrCatalogUnauthorized) {
			s.catalogLim.fail(clientIP(r), s.cfg.Now())
			s.unauthorizedDeviceCatalog(w, r)
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "catalog_unavailable", "device catalog is unavailable")
		return
	}
	if r.ContentLength > maxPunchBody {
		writeErr(w, http.StatusRequestEntityTooLarge, "body", "request body too large")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPunchBody+1))
	if err != nil || len(body) > maxPunchBody {
		writeErr(w, http.StatusBadRequest, "body", "invalid request body")
		return
	}
	var req punchEndpointsBody
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "json", "invalid JSON")
		return
	}
	cleaned := make([]string, 0, len(req.Endpoints))
	seen := map[string]bool{}
	for _, raw := range req.Endpoints {
		ep := devicecatalog.PunchableEndpoint(raw)
		if ep == "" || seen[ep] {
			continue
		}
		seen[ep] = true
		cleaned = append(cleaned, ep)
		if len(cleaned) >= devicecatalog.MaxPunchEndpoints {
			break
		}
	}
	changed := s.setPunchEndpoints(deviceID, cleaned)
	if changed {
		s.catalogLive.Notify(statusKindState)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) punchEndpointsFor(deviceID string) []string {
	s.punchMu.Lock()
	defer s.punchMu.Unlock()
	src := s.punchReported[deviceID]
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func (s *Server) setPunchEndpoints(deviceID string, endpoints []string) bool {
	s.punchMu.Lock()
	defer s.punchMu.Unlock()
	prev := s.punchReported[deviceID]
	if len(prev) == len(endpoints) {
		same := true
		for i := range endpoints {
			if prev[i] != endpoints[i] {
				same = false
				break
			}
		}
		if same {
			return false
		}
	}
	if len(endpoints) == 0 {
		delete(s.punchReported, deviceID)
		return len(prev) > 0
	}
	cp := make([]string, len(endpoints))
	copy(cp, endpoints)
	s.punchReported[deviceID] = cp
	return true
}

func punchAddrsFromEndpoints(endpoints []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(endpoints))
	seen := map[netip.Addr]bool{}
	for _, ep := range endpoints {
		ap, err := netip.ParseAddrPort(ep)
		if err != nil {
			continue
		}
		a := ap.Addr().Unmap()
		if !a.Is4() || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// publicEndpointAddr resolves settings.endpoint's host to a public IPv4
// address suitable for hairpin punch candidates. Private or failed lookups
// yield a zero addr (no synthetic candidate).
func (s *Server) publicEndpointAddr() netip.Addr {
	if s == nil || s.st == nil {
		return netip.Addr{}
	}
	ep := strings.TrimSpace(s.st.Settings().Endpoint)
	host, _, err := net.SplitHostPort(ep)
	if err != nil || host == "" {
		return netip.Addr{}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() {
			return ip
		}
		return netip.Addr{}
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return netip.Addr{}
	}
	for _, raw := range ips {
		ip, ok := netip.AddrFromSlice(raw)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.Is4() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() {
			return ip
		}
	}
	return netip.Addr{}
}

package console

import (
	"encoding/json"
	"net/http"
	"time"

	"lazywolf/internal/store"
	"lazywolf/internal/version"
)

// presenceRuntime is optional: engines that expose peer presence changes
// wake the status stream without a polling loop.
type presenceRuntime interface {
	SubscribePresence() (<-chan struct{}, func())
}

const (
	statusStreamPath   = "/api/status/stream"
	statusWriteTimeout = 5 * time.Second
	statusPingInterval = 25 * time.Second
	statusPongWait     = 10 * time.Second
)

type statusStreamMsg struct {
	ConnectPath   string               `json:"connect_path,omitempty"`
	Type          string               `json:"type"`
	Revision      uint64               `json:"revision,omitempty"`
	Kinds         []statusKind         `json:"kinds,omitempty"`
	Devices       []deviceView         `json:"devices"`
	Services      []serviceView        `json:"services"`
	Grants        []store.Grant        `json:"grants"`
	Claims        []claimView          `json:"claims"`
	ShareRequests []store.ShareRequest `json:"share_requests"`
	Status        map[string]any       `json:"status,omitempty"`
	State         string               `json:"state,omitempty"`
}

// watchPresenceRevision records online-set changes even without an open tab.
func (s *Server) watchPresenceRevision() {
	pr, ok := s.cfg.Runtime.(presenceRuntime)
	if !ok {
		return
	}
	s.watchStatusChanges(pr.SubscribePresence())
}

// Keep the status revision current when browser availability changes.
func (s *Server) watchStatusChanges(ch <-chan struct{}, unsub func()) {
	if ch == nil {
		if unsub != nil {
			unsub()
		}
		return
	}
	go func() {
		if unsub != nil {
			defer unsub()
		}
		for {
			select {
			case <-s.closing:
				return
			case _, ok := <-ch:
				if !ok {
					return
				}
				s.live.Notify(statusKindPresence)
			}
		}
	}()
}

func (s *Server) statusStream(w http.ResponseWriter, r *http.Request) {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		writeErr(w, http.StatusForbidden, "forbidden", "same-origin only")
		return
	}
	scheme := "http"
	https := requestHTTPS(r)
	if https {
		scheme = "https"
	}
	self := normalizeHost(r.Host, https)
	if origin := r.Header.Get("Origin"); origin != "" {
		if !sameOrigin(origin, scheme, self, https) {
			writeErr(w, http.StatusForbidden, "forbidden", "same-origin only")
			return
		}
	} else if ref := r.Header.Get("Referer"); ref != "" && !sameOrigin(ref, scheme, self, https) {
		writeErr(w, http.StatusForbidden, "forbidden", "same-origin only")
		return
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return
	}
	key, ok := tokenKey(c.Value)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return
	}
	allowRemembered := rememberAllowed(r)
	done, deadline, ok := s.sess.watch(key, allowRemembered)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return
	}
	select {
	case <-s.closing:
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "server stopping")
		return
	default:
	}
	updates, unsubscribe := s.live.Subscribe()
	if updates == nil {
		writeErr(w, http.StatusServiceUnavailable, "busy", "event stream capacity reached")
		return
	}
	defer unsubscribe()

	ws, err := acceptWebSocket(w, r)
	if err != nil {
		if err == errWSNotUpgrade {
			writeErr(w, http.StatusUpgradeRequired, "upgrade_required", "use the WebSocket status stream")
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "streaming unavailable")
		return
	}
	defer ws.Close()

	writeMsg := func(msg statusStreamMsg) error {
		body, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		return ws.WriteTextUntil(body, time.Now().Add(statusWriteTimeout))
	}

	rev := s.live.Revision()
	if err := writeMsg(statusStreamMsg{Type: "hello", Revision: rev}); err != nil {
		return
	}
	// Older pages send ?since=N. Revisions and viewer capabilities are
	// process-local, so even a matching cursor needs one opening snapshot.
	initial := s.buildStatusSync(nil)
	if err := writeMsg(initial); err != nil {
		return
	}
	delivered := initial.Revision

	incoming := make(chan string, 4)
	readErr := make(chan error, 1)
	go func() {
		for {
			_ = ws.SetReadDeadline(time.Now().Add(statusPingInterval + statusPongWait))
			op, payload, err := ws.ReadMessage()
			if err != nil {
				readErr <- err
				return
			}
			switch op {
			case 0x9:
				if err := ws.WritePongUntil(payload, time.Now().Add(statusWriteTimeout)); err != nil {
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

	ping := time.NewTicker(statusPingInterval)
	defer ping.Stop()
	coalesce := make(chan struct{}, 1)
	pendingKinds := map[statusKind]struct{}{}
	armCoalesce := func(kinds ...statusKind) {
		for _, k := range kinds {
			if k != "" {
				pendingKinds[k] = struct{}{}
			}
		}
		// Push on the change event itself; a pending flag coalesces bursts
		// without a debounce timer.
		select {
		case coalesce <- struct{}{}:
		default:
		}
	}
	flush := func() error {
		kinds := make([]statusKind, 0, len(pendingKinds))
		for k := range pendingKinds {
			kinds = append(kinds, k)
		}
		pendingKinds = map[statusKind]struct{}{}
		if _, _, ok = s.sess.watch(key, allowRemembered); !ok {
			_ = writeMsg(statusStreamMsg{Type: "session", State: "expired"})
			return errWSClosed
		}
		// A wake queued between Subscribe and the opening snapshot may
		// already be covered. Changes during a snapshot still need a push.
		if s.live.Revision() == delivered {
			return nil
		}
		next := s.buildStatusSync(kinds)
		if err := writeMsg(next); err != nil {
			return err
		}
		delivered = next.Revision
		return nil
	}

	delay := deadline.Sub(s.cfg.Now())
	if delay < 0 {
		delay = 0
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	awaitingPong := false

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.closing:
			return
		case <-done:
			_ = writeMsg(statusStreamMsg{Type: "session", State: "expired"})
			return
		case <-readErr:
			return
		case msg := <-incoming:
			if msg == "pong" {
				awaitingPong = false
			}
		case <-timer.C:
			_, deadline, ok = s.sess.watch(key, allowRemembered)
			if !ok {
				_ = writeMsg(statusStreamMsg{Type: "session", State: "expired"})
				return
			}
			delay = deadline.Sub(s.cfg.Now())
			if delay < 0 {
				delay = 0
			}
			timer.Reset(delay)
		case <-ping.C:
			if awaitingPong {
				return
			}
			if err := writeMsg(statusStreamMsg{Type: "ping"}); err != nil {
				return
			}
			awaitingPong = true
		case <-updates:
			kinds := s.live.Take(updates)
			if len(kinds) == 0 {
				kinds = []statusKind{statusKindState}
			}
			armCoalesce(kinds...)
		case <-coalesce:
			if err := flush(); err != nil {
				return
			}
		}
	}
}

func (s *Server) buildStatusSync(kinds []statusKind) statusStreamMsg {
	// Capture the cursor before the reads. A concurrent update must not
	// give an older snapshot the newer revision and suppress its wake.
	revision := s.live.Revision()
	grants := s.st.Grants()
	if grants == nil {
		grants = []store.Grant{}
	}
	devices := s.deviceViews()
	if devices == nil {
		devices = []deviceView{}
	}
	services := s.serviceViews()
	if services == nil {
		services = []serviceView{}
	}
	claims := s.claimViews()
	if claims == nil {
		claims = []claimView{}
	}
	return statusStreamMsg{
		ConnectPath:   store.NormConnectPath(s.st.Settings().ConnectPath),
		Type:          "sync",
		Revision:      revision,
		Kinds:         kinds,
		Devices:       devices,
		Services:      services,
		Grants:        grants,
		Claims:        claims,
		ShareRequests: s.st.ShareRequests(),
		Status:        s.statusView(),
	}
}

func (s *Server) deviceViews() []deviceView {
	devs := s.st.Devices()
	now := s.cfg.Now()
	engineRunning := runtimeRunning(s.cfg.Runtime)
	var peers map[string]PeerStatus
	if engineRunning && s.cfg.Runtime != nil {
		for _, d := range devs {
			if d.Status == store.StatusActive {
				st := s.cfg.Runtime.Status()
				peers = make(map[string]PeerStatus, len(st.Peers))
				for _, p := range st.Peers {
					peers[p.DeviceID] = p
				}
				break
			}
		}
	}
	out := make([]deviceView, 0, len(devs))
	for _, d := range devs {
		d.ExpirePurpose(now)
		v := deviceView{Device: d, CanPublish: s.st.CanPublish(d.ID), Inconsistent: s.st.Inconsistent(d.ID)}
		v.BrowserCapability = s.st.BrowserCapability(d.ID)
		v.CanCheckServices = d.Status == store.StatusActive && !v.Inconsistent && s.checkSessionActive(d.ID)
		if p, ok := peers[d.ID]; ok && d.Status == store.StatusActive {
			v.LastHandshake = p.LastHandshake
			v.NeverHandshaked = p.LastHandshake == nil
			v.Endpoint = p.Endpoint
		}
		v.Online = deviceOnline(d.Status, v.Inconsistent, engineRunning, s.presence.online(d.ID))
		out = append(out, v)
	}
	return out
}

func (s *Server) serviceViews() []serviceView {
	svcs := s.st.Services()
	out := make([]serviceView, 0, len(svcs))
	for _, sv := range svcs {
		out = append(out, s.view(sv))
	}
	return out
}

func (s *Server) claimViews() []claimView {
	cs := s.st.Claims()
	out := make([]claimView, 0, len(cs))
	for i := len(cs) - 1; i >= 0; i-- {
		out = append(out, s.claimView(cs[i]))
	}
	return out
}

func (s *Server) statusView() map[string]any {
	running := runtimeRunning(s.cfg.Runtime)
	out := map[string]any{"version": version.Version, "engine": running, "storage_uncertain": s.st.StateUncertain()}
	if s.cfg.AuditHealth != nil {
		out["audit"] = s.auditHealth()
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
	if running && s.cfg.Runtime != nil {
		rs := s.cfg.Runtime.Status()
		hs, online := 0, 0
		for _, p := range rs.Peers {
			if p.LastHandshake != nil {
				hs++
			}
		}
		// Online devices are the active ones holding an authenticated stream,
		// matching deviceViews instead of a handshake-age heuristic.
		for _, d := range devs {
			if d.Status == store.StatusActive && s.presence.online(d.ID) {
				online++
			}
		}
		out["listen_port"] = rs.ListenPort
		out["dns_upstream"] = rs.DNSUpstream
		out["peers"] = len(rs.Peers)
		out["peers_handshaked"] = hs
		out["peers_online"] = online
		out["flows"] = rs.Flows
	} else {
		out["flows"] = 0
		out["peers"] = 0
		out["peers_handshaked"] = 0
		out["peers_online"] = 0
		out["dns_upstream"] = ""
	}
	return out
}

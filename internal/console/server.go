// Package console is LazyWolf's local web console: an authenticated JSON
// API under /api/ and a small embedded page.
//
// Request pipeline (every request): security headers -> Host allowlist
// (DNS rebinding) -> for state-changing methods: custom header + Origin /
// Referer / Sec-Fetch-Site same-origin checks (CSRF) -> /api/: setup check
// (no admin password = 503, except POST /api/setup over HTTPS) -> session
// check (except /api/login and first-run POST /api/setup).
package console

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/auth"
	"lazywolf/internal/authguard"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/homebrowser"
	"lazywolf/internal/homebrowser/browserhost"
	"lazywolf/internal/ota"
	"lazywolf/internal/store"
)

// Runtime is the running engine as the console sees it.
type Runtime interface {
	Status() RuntimeStatus
	RunningSettings() store.Settings
}

// RuntimeStatus is the engine's public runtime state.
type RuntimeStatus struct {
	ListenPort   uint16
	DNSUpstream  string // "" if in-tunnel DNS is disabled
	Flows        int
	Peers        []PeerStatus
	RateWarnings []RateWarning
}

// RateWarning is a recent strict connection-limit event, not an assertion
// that the cooldown is still active.
type RateWarning struct {
	At              time.Time `json:"at"`
	DeviceName      string    `json:"device_name"`
	ServiceName     string    `json:"service_name"`
	CooldownSeconds float64   `json:"cooldown_seconds"`
}

// AuditHealth contains only counters and flags, never log contents.
// Dropped counts records lost by the audit pipeline in this process.
// RedactedIDs counts committed operations whose legacy identifiers could
// not be recorded. Failed means new records may still be unsaved.
// FirstDroppedAt and LastDroppedAt, when set, bound the observed losses
// in this process; they are not a recoverable sequence map.
type AuditHealth struct {
	Degraded    bool   `json:"degraded"`
	Dropped     uint64 `json:"dropped"`
	RedactedIDs uint64 `json:"redacted_ids"`
	Failed      bool   `json:"failed,omitempty"`
	// Unavailable means the audit writer did not open, so new records
	// cannot be saved and the on-disk list may also be unreadable.
	Unavailable    bool       `json:"unavailable,omitempty"`
	FirstDroppedAt *time.Time `json:"first_dropped_at,omitempty"`
	LastDroppedAt  *time.Time `json:"last_dropped_at,omitempty"`
	Acknowledged   bool       `json:"acknowledged"`
}

// PeerStatus is one configured WireGuard peer.
type PeerStatus struct {
	DeviceID      string     `json:"device_id"`
	Name          string     `json:"name"`
	TunnelIP      string     `json:"tunnel_ip"`
	LastHandshake *time.Time `json:"last_handshake"` // null: never
	// Endpoint is the peer's current remote UDP address ("ip:port") as
	// WireGuard knows it: where its last authenticated packet came from.
	Endpoint string `json:"endpoint,omitempty"`
	RxBytes  uint64 `json:"rx_bytes"`
	TxBytes  uint64 `json:"tx_bytes"`
	Flows    int    `json:"flows"`
}

// Config configures a Server. Store is required.
type Config struct {
	Store     *store.Store
	Runtime   Runtime // nil: no status; running settings = settings at New
	UpdateDir string  // private signed client packages; empty disables distribution

	// HomeSessionChanges signals desktop changes on a Windows service host.
	// Only the signed-in console subscribes, independently of peer presence.
	HomeSessionChanges <-chan struct{}
	// Local facts for the signed-in administrator only. Never use the HTTP
	// Host header or a remote viewer's address to identify the home PC.
	HomeIPv4       func() string
	LoopbackClosed func() func(uint16) bool

	// IsLocal reports whether a target host is this machine (for the
	// login_protect "auto" display); nil = never.
	IsLocal func(host string) bool

	// FolderBackend talks to a device-side folder helper. Nil uses the
	// Runtime when it implements FolderDialer, otherwise file ops fail.
	FolderBackend FolderBackend

	// Hosts are the accepted Host header values ("host:port", see
	// AllowedHosts). Requests with any other Host get 421.
	Hosts []string
	// External enables the separate, device-only HTTPS entry point.
	// Its address must never be added to Hosts.
	External *ExternalEntry
	// ExternalSource supplies an immutable entry after live pairing. It
	// must be concurrency safe. A nil result means no pairing.
	ExternalSource func() *ExternalEntry
	// RelayAdmin is available only to a signed-in administrator directly
	// on the home PC over HTTPS. Nil hides standalone relay management.
	RelayAdmin func(context.Context, RelayRequest) (RelayStatus, error)
	// RelayAuth reports aggregate counters for currently running relay paths.
	RelayAuth func() authguard.Stats

	Logf func(format string, args ...any) // default log.Printf
	Now  func() time.Time                 // default time.Now
	// Audit receives structured mutation outcomes. It must be concurrency-safe
	// and nonblocking: audit I/O and queue management belong to the caller.
	// Nil disables this hook. Events contain no passwords, claim tokens,
	// configuration, names, target addresses, raw paths or request bodies.
	Audit func(audit.AuditEvent)
	// AuditHealth must be concurrency-safe and nonblocking. Nil means health
	// is unavailable, not that audit is healthy.
	AuditHealth func() AuditHealth
	// AuditLog lists remaining on-disk records for the signed-in admin.
	// It must be concurrency-safe. Nil means listing and export are
	// unavailable. The result must not include file paths, credentials,
	// or raw filesystem error text.
	AuditLog func() (AuditLogSnapshot, error)

	SessionIdle time.Duration // ordinary session idle timeout, default 30 min
	SessionMax  time.Duration // ordinary session absolute lifetime, default 12 h
	MaxSessions int           // default 32
	Login       LoginLimits   // default DefaultLoginLimits
	VerifySlots int           // concurrent argon2id verifications, default 2
	VerifyWait  time.Duration // longest wait for a verification slot, default 100 ms; then 429
	MaxPending  int           // login attempts outstanding at once (all addresses), default 8

	// HashParams are used when hashing a first-run admin password.
	// Zero (Memory == 0) means auth.DefaultParams. Tests lower them.
	HashParams auth.Params

	// TLS: the listener serves HTTPS (claim link URLs use https://).
	TLS bool
	// TLSInfo describes the console certificate (shown to the signed-in
	// admin in /api/status and with claim links); nil without TLS.
	TLSInfo *TLSInfo
	// CertForURL returns the certificate a client sees at hostport
	// ("name:8443"). Used for claim URLs that are not the console
	// listen port (a reverse proxy). Nil: the server probes that
	// address over TLS. Tests stub this to avoid a network call.
	CertForURL func(hostport string) (*TLSInfo, error)
	Claim      ClaimLimits // public /claim/ limits, default DefaultClaimLimits
	QR         QREncoder   // default: go-qrcode (DefaultQR)
}

// TLSInfo is the console certificate as shown to the admin. Both values
// are public.
type TLSInfo struct {
	CertSHA256 string    `json:"cert_sha256"` // certificate fingerprint, "AB:CD:..." (what browsers show)
	SPKISHA256 string    `json:"spki_sha256"` // SPKI pin, 64 lowercase hex (client claim -tls-spki-sha256)
	NotAfter   time.Time `json:"not_after"`
}

// Server serves the console.
type Server struct {
	cfg              Config
	st               *store.Store
	homepage         string
	hosts            map[string]bool
	proxyHostsMu     sync.Mutex
	proxyHosts       map[string]bool // reverse-proxy Host values learned after admin login
	sess             *sessions
	lim              *loginLimiter
	agentGuard       *authguard.Guard
	nextAgentAlert   atomic.Int64
	nextLimitAlert   atomic.Int64
	claimLim         *claimLimiter
	catalogLim       *claimLimiter
	windows          windowPool
	openDashboard    homebrowser.OpenSurface
	qr               QREncoder
	verify           chan struct{}
	checkPW          func(encoded string, pw []byte) (bool, error) // auth.Verify; tests count calls
	hashPW           func(pw []byte, p auth.Params) (string, error)
	hashParams       auth.Params
	running0         store.Settings // used when Runtime is nil
	api              *http.ServeMux
	routes           []route
	closing          chan struct{}
	closeOnce        sync.Once
	auditRedacted    atomic.Uint64
	auditAckMu       sync.Mutex
	auditAckDropped  uint64
	auditAckRedacted uint64
	auditAckFailed   bool
	auditAckSet      bool
	pinMu            sync.Mutex
	pinCache         map[string]pinnedCert // hostport -> public claim cert
	live             *statusHub
	checkMu          sync.Mutex
	checkSessions    map[string]int
	checkSlots       chan struct{} // concurrent administrator service previews
	catalogLive      *statusHub
	purposeLive      *statusHub
	presence         *devicePresence
	punchMu          sync.Mutex
	punchReported    map[string][]string // deviceID -> punchable local endpoints
	updates          updateRepository
	folderUploads    folderUploads
	official         *officialSync
}

type route struct {
	method, path string
	public       bool // no session required (login and first-run setup)
}

// SessionCookie is the session cookie's name.
const SessionCookie = "lazywolf_session"

// CSRFHeader must be present ("1") on every state-changing request. A
// cross-site page cannot add a custom header without a CORS preflight,
// which this server never approves.
const CSRFHeader = "X-LazyWolf"

const (
	maxBody      = 64 << 10
	maxLoginBody = 4 << 10
)

// New builds a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("console: no store")
	}
	if len(cfg.Hosts) == 0 {
		return nil, errors.New("console: no allowed Host values")
	}
	if err := cfg.configureExternal(); err != nil {
		return nil, err
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.IsLocal == nil {
		cfg.IsLocal = func(string) bool { return false }
	}
	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = 30 * time.Minute
	}
	if cfg.SessionMax <= 0 {
		cfg.SessionMax = 12 * time.Hour
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 32
	}
	if cfg.Login == (LoginLimits{}) {
		cfg.Login = DefaultLoginLimits
	}
	if cfg.VerifySlots <= 0 {
		cfg.VerifySlots = 2
	}
	if cfg.VerifyWait <= 0 {
		cfg.VerifyWait = 100 * time.Millisecond
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = 8
	}
	if cfg.Claim == (ClaimLimits{}) {
		cfg.Claim = DefaultClaimLimits
	}
	if cfg.QR == nil {
		cfg.QR = DefaultQR
	}
	s := &Server{
		cfg:        cfg,
		st:         cfg.Store,
		homepage:   loadHomepage(cfg.Store.Dir()),
		hosts:      map[string]bool{},
		proxyHosts: map[string]bool{},
		sess:       newSessions(cfg.SessionIdle, cfg.SessionMax, cfg.MaxSessions, cfg.Now),
		lim:        newLoginLimiter(cfg.Login, cfg.MaxPending),
		claimLim:   newClaimLimiter(cfg.Claim),
		agentGuard: authguard.New(authguard.Config{
			MaxPending: 16, MaxPerPeer: 4, Failures: 12,
			Window: time.Minute, Cooldown: 15 * time.Second, Now: cfg.Now,
		}),
		updates: updateRepository{
			inspect: ota.Inspect, uploads: make(map[string]*pendingUpdate),
			heads: make(map[string]updateHead), downloads: make(chan struct{}, 6),
		},
		catalogLim:    newClaimLimiter(ClaimLimits{Requests: 60, Window: time.Minute, Failures: 10, Lockout: time.Minute}),
		qr:            cfg.QR,
		verify:        make(chan struct{}, cfg.VerifySlots),
		checkSlots:    make(chan struct{}, 4),
		openDashboard: browserhost.Open,
		checkPW:       auth.Verify,
		hashPW:        auth.Hash,
		hashParams:    cfg.HashParams,
		running0:      cfg.Store.Settings(),
		api:           http.NewServeMux(),
		closing:       make(chan struct{}),
		pinCache:      map[string]pinnedCert{},
	}
	if s.hashParams.Memory == 0 {
		s.hashParams = auth.DefaultParams
	}
	if err := s.sess.openRemembered(cfg.Store); err != nil {
		// A damaged file or an offline password reset must allow normal login.
		cfg.Logf("console: previously remembered browser sessions could not be restored")
	}
	for _, h := range cfg.Hosts {
		s.hosts[normalizeHost(h, false)] = true
	}
	s.live = newStatusHub()
	s.catalogLive = newStatusHub()
	s.purposeLive = newStatusHub()
	s.presence = newDevicePresence()
	s.punchReported = map[string][]string{}
	notifyReview := func() {
		s.live.Notify(statusKindState)
		s.purposeLive.Notify(statusKindState)
	}
	s.st.OnChange(notifyReview)
	s.st.OnShareQueueChange(notifyReview)
	s.watchPresenceRevision()
	s.watchStatusChanges(cfg.HomeSessionChanges, nil)
	s.watchCatalogRevision()
	s.registerAPI()
	s.official = newOfficialSync(s)
	s.official.restore()
	return s, nil
}

// hostAllowed reports whether r's Host header may be served. Configured
// Hosts always pass. A reverse proxy on this machine may also pass a Host
// whose port differs from the console listen port (for example :8443 in
// front of :7660): the peer must be loopback, and same-port foreign Hosts
// stay refused so DNS rebinding to the listen address still gets 421.
func (s *Server) hostAllowed(r *http.Request) bool {
	h := normalizeHost(r.Host, r.TLS != nil)
	if e, _ := s.cfg.externalEntry(); e != nil && strings.EqualFold(h, e.Address) {
		return false // never learn it as an administrative reverse proxy
	}
	if s.hosts[h] {
		return true
	}
	s.proxyHostsMu.Lock()
	learned := s.proxyHosts[h]
	s.proxyHostsMu.Unlock()
	if learned {
		return true
	}
	return remoteIsLoopback(r.RemoteAddr) && s.reverseProxyHost(h)
}

// reverseProxyHost reports whether normalized host:port looks like a
// front-door reverse proxy name (port other than the console listen port).
func (s *Server) reverseProxyHost(normalized string) bool {
	host, port, err := net.SplitHostPort(normalized)
	if err != nil || host == "" || port == "" {
		return false
	}
	if claimuri.IsLoopbackHost(host) {
		return false
	}
	listenPort, ok := listenPortFromHosts(s.cfg.Hosts)
	return ok && port != listenPort
}

// observeProxyHost remembers a reverse-proxy Host after an admin has
// signed in through it, so claim links and connect endpoints can advertise
// that public name without a -console-host flag.
func (s *Server) observeProxyHost(r *http.Request) {
	if !remoteIsLoopback(r.RemoteAddr) {
		return
	}
	h := normalizeHost(r.Host, r.TLS != nil)
	if s.hosts[h] || !s.reverseProxyHost(h) {
		return
	}
	s.proxyHostsMu.Lock()
	defer s.proxyHostsMu.Unlock()
	if s.proxyHosts[h] {
		return
	}
	s.proxyHosts[h] = true
	s.cfg.Logf("console: learned reverse-proxy host %s", h)
	s.rememberFrontDoor(h)
}

// advertisedHosts is the configured Host list plus reverse-proxy names
// learned after an admin signed in through them.
func (s *Server) advertisedHosts() []string {
	s.proxyHostsMu.Lock()
	defer s.proxyHostsMu.Unlock()
	out := append([]string{}, s.cfg.Hosts...)
	for h := range s.proxyHosts {
		out = append(out, h)
	}
	return out
}

// AllowedHosts lists the Host header values for a console listening on
// ln: 127.0.0.1, localhost and [::1] always; the bound address (or every
// interface address for an unspecified bind); and extra names
// ("name" or "name:port"), for -allow-lan setups reached by name.
func AllowedHosts(ln *net.TCPAddr, extra []string) []string {
	port := strconv.Itoa(ln.Port)
	out := []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port}
	add := func(ip net.IP) {
		if ip != nil {
			out = append(out, net.JoinHostPort(ip.String(), port))
		}
	}
	if ln.IP == nil || ln.IP.IsUnspecified() {
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok {
					add(n.IP)
				}
			}
		}
	} else {
		add(ln.IP)
	}
	for _, e := range extra {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(e); err != nil {
			e = net.JoinHostPort(strings.Trim(e, "[]"), port)
		}
		out = append(out, e)
	}
	return out
}

// normalizeHost lower-cases host[:port] and adds the scheme's default
// port when absent.
func normalizeHost(h string, tls bool) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if _, _, err := net.SplitHostPort(h); err != nil {
		port := "80"
		if tls {
			port = "443"
		}
		return net.JoinHostPort(strings.Trim(h, "[]"), port)
	}
	return h
}

// Handler returns the console's http.Handler.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }

// Close ends event streams before the HTTP server begins graceful shutdown.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.closing)
		s.official.close()
		s.updates.stopUploads()
		s.folderUploads.close()
	})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	origPath := r.URL.Path
	escaped := r.URL.RawPath != ""
	logical := stripConsoleMount(origPath)
	// /lazywolf/api and /lazywolf/ (UI) alias the root paths. Family
	// claim links stay at root /claim/ only — do not alias them.
	claimAlias := !strings.HasPrefix(origPath, claimPrefix) && strings.HasPrefix(logical, claimPrefix)
	if !strings.HasPrefix(origPath, claimPrefix) && !claimAlias && logical != origPath {
		r = requestWithConsoleMount(r)
	}
	w, r, finishAudit := s.beginAudit(w, r)
	defer finishAudit()
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	api := isAPIPath(r.URL.Path)
	if api {
		h.Set("Cache-Control", "no-store")
	}

	if !s.hostAllowed(r) {
		writeErr(w, http.StatusMisdirectedRequest, "bad_host", "Host header not allowed (DNS rebinding protection)")
		return
	}
	// The one-time device links: no session, their own checks (claim.go).
	if strings.HasPrefix(origPath, claimPrefix) {
		s.serveClaim(w, r, nil)
		return
	}
	if claimAlias {
		http.NotFound(w, r)
		return
	}
	if escaped && (strings.HasPrefix(logical, deviceUpdatesPath) || strings.HasPrefix(logical, adminUpdatesPath+"/") ||
		strings.HasPrefix(logical, agentDashboardsPath) || strings.HasPrefix(logical, agentTasksPath)) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "invalid request path")
		return
	}
	if s.serveDeviceAPI(w, r, escaped) {
		return
	}
	// A Bearer credential is exclusive agent authentication: it never
	// falls back to the console session cookie, and cookie CSRF rules
	// do not apply (the secret is not sent automatically by browsers).
	if api {
		if token, ok := authorizationBearer(r); ok {
			s.serveAgentAPI(w, r, token)
			return
		}
	}
	if !safeMethod(r.Method) {
		if msg := s.crossSite(r); msg != "" {
			s.cfg.Logf("console: refused %s %s from %s: %s", r.Method, r.URL.Path, clientIP(r), msg)
			writeErr(w, http.StatusForbidden, "csrf", msg)
			return
		}
		if r.ContentLength != 0 && !isJSON(r.Header.Get("Content-Type")) && !updateUploadRequest(r) {
			writeErr(w, http.StatusUnsupportedMediaType, "content_type", "request body must be application/json")
			return
		}
	}
	if !api {
		if s.authed(r) {
			s.observeProxyHost(r)
		}
		s.serveStatic(w, r)
		return
	}
	if !s.st.HasAdminPassword() {
		if r.URL.Path == "/api/setup" && r.Method == http.MethodPost {
			s.api.ServeHTTP(w, r)
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "setup_required",
			"no admin password is set: set it in the console over HTTPS, or stop LazyWolf, run 'lazywolf passwd', then start it again")
		return
	}
	authed := false
	switch r.URL.Path {
	case "/api/warnings/events", statusStreamPath, officialEventsPath:
		if c, err := r.Cookie(SessionCookie); err == nil {
			if key, ok := tokenKey(c.Value); ok {
				_, _, authed = s.sess.watch(key, rememberAllowed(r))
			}
		}
	default:
		authed = s.isPublic(r) || s.authed(r)
	}
	if !authed {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return
	}
	s.observeProxyHost(r)
	s.api.ServeHTTP(w, r)
}

func safeMethod(m string) bool { return m == http.MethodGet || m == http.MethodHead }

func isJSON(ct string) bool {
	mt, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(mt), "application/json")
}

// crossSite returns why a state-changing request is refused ("" = ok).
func (s *Server) crossSite(r *http.Request) string {
	if r.Header.Get(CSRFHeader) != "1" {
		return "missing " + CSRFHeader + " header"
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return "cross-site request"
	}
	https := requestHTTPS(r)
	self := normalizeHost(r.Host, https)
	scheme := "http"
	if https {
		scheme = "https"
	}
	if o := r.Header.Get("Origin"); o != "" {
		if !sameOrigin(o, scheme, self, https) {
			return "cross-origin request"
		}
	} else if ref := r.Header.Get("Referer"); ref != "" {
		if !sameOrigin(ref, scheme, self, https) {
			return "cross-origin referer"
		}
	}
	return ""
}

// sameOrigin checks an Origin or Referer value against scheme://self.
func sameOrigin(v, scheme, self string, tls bool) bool {
	rest, ok := strings.CutPrefix(v, scheme+"://")
	if !ok {
		return false // also rejects "null"
	}
	host, _, _ := strings.Cut(rest, "/")
	return host != "" && !strings.ContainsAny(host, "@?#") && normalizeHost(host, tls) == self
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) isPublic(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	return r.URL.Path == "/api/login" || r.URL.Path == "/api/setup"
}

// requestHTTPS reports whether this request arrived over TLS, or through a
// loopback reverse proxy that marked it as HTTPS. X-Forwarded-Proto and
// Forwarded are ignored unless the immediate peer is loopback, so a client
// on the LAN cannot mark a plaintext request as secure.
func requestHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !remoteIsLoopback(r.RemoteAddr) {
		return false
	}
	if strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	for _, part := range strings.Split(r.Header.Get("Forwarded"), ",") {
		for _, field := range strings.Split(part, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(field), "=")
			if ok && strings.EqualFold(k, "proto") && strings.EqualFold(strings.Trim(v, `"`), "https") {
				return true
			}
		}
	}
	return false
}

func remoteIsLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Cleartext is acceptable only for a literal loopback origin and peer. A
// reverse proxy on the same machine does not turn a remote HTTP origin local.
func rememberAllowed(r *http.Request) bool {
	if requestHTTPS(r) {
		return true
	}
	if r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" ||
		r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("X-Forwarded-Proto") != "" {
		return false
	}
	host, _, _ := net.SplitHostPort(normalizeHost(r.Host, false))
	return remoteIsLoopback(r.RemoteAddr) && (host == "localhost" || net.ParseIP(host).IsLoopback())
}

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(SessionCookie)
	return err == nil && s.sess.touch(c.Value, rememberAllowed(r))
}

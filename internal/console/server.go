// Package console is LazyWolf's local web console: an authenticated JSON
// API under /api/ and a small embedded page.
//
// Request pipeline (every request): security headers -> Host allowlist
// (DNS rebinding) -> for state-changing methods: custom header + Origin /
// Referer / Sec-Fetch-Site same-origin checks (CSRF) -> /api/: setup check
// (no admin password = 503) -> session check (except /api/login).
package console

import (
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
	"lazywolf/internal/devicecatalog"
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
// Dropped counts records lost by the audit pipeline. RedactedIDs counts
// committed operations whose legacy identifiers could not be recorded.
type AuditHealth struct {
	Degraded    bool   `json:"degraded"`
	Dropped     uint64 `json:"dropped"`
	RedactedIDs uint64 `json:"redacted_ids"`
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
	Store   *store.Store
	Runtime Runtime // nil: no status; running settings = settings at New

	// IsLocal reports whether a target host is this machine (for the
	// login_protect "auto" display); nil = never.
	IsLocal func(host string) bool

	// Hosts are the accepted Host header values ("host:port", see
	// AllowedHosts). Requests with any other Host get 421.
	Hosts []string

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

	SessionIdle time.Duration // default 30 min
	SessionMax  time.Duration // default 12 h
	MaxSessions int           // default 32
	Login       LoginLimits   // default DefaultLoginLimits
	VerifySlots int           // concurrent argon2id verifications, default 2
	VerifyWait  time.Duration // longest wait for a verification slot, default 100 ms; then 429
	MaxPending  int           // login attempts outstanding at once (all addresses), default 8

	// TLS: the listener serves HTTPS (claim link URLs use https://).
	TLS bool
	// TLSInfo describes the console certificate (shown to the signed-in
	// admin in /api/status and with claim links); nil without TLS.
	TLSInfo *TLSInfo
	Claim   ClaimLimits // public /claim/ limits, default DefaultClaimLimits
	QR      QREncoder   // default: go-qrcode (DefaultQR)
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
	cfg           Config
	st            *store.Store
	hosts         map[string]bool
	sess          *sessions
	lim           *loginLimiter
	claimLim      *claimLimiter
	catalogLim    *claimLimiter
	qr            QREncoder
	verify        chan struct{}
	checkPW       func(encoded string, pw []byte) (bool, error) // auth.Verify; tests count calls
	running0      store.Settings                                // used when Runtime is nil
	api           *http.ServeMux
	routes        []route
	closing       chan struct{}
	closeOnce     sync.Once
	auditRedacted atomic.Uint64
}

type route struct {
	method, path string
	public       bool // no session required (login only)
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
		hosts:      map[string]bool{},
		sess:       newSessions(cfg.SessionIdle, cfg.SessionMax, cfg.MaxSessions, cfg.Now),
		lim:        newLoginLimiter(cfg.Login, cfg.MaxPending),
		claimLim:   newClaimLimiter(cfg.Claim),
		catalogLim: newClaimLimiter(ClaimLimits{Requests: 60, Window: time.Minute, Failures: 10, Lockout: time.Minute}),
		qr:         cfg.QR,
		verify:     make(chan struct{}, cfg.VerifySlots),
		checkPW:    auth.Verify,
		running0:   cfg.Store.Settings(),
		api:        http.NewServeMux(),
		closing:    make(chan struct{}),
	}
	for _, h := range cfg.Hosts {
		s.hosts[normalizeHost(h, false)] = true
	}
	s.registerAPI()
	return s, nil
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
func (s *Server) Close() { s.closeOnce.Do(func() { close(s.closing) }) }

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	w, r, finishAudit := s.beginAudit(w, r)
	defer finishAudit()
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	api := r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/")
	if api {
		h.Set("Cache-Control", "no-store")
	}

	if !s.hosts[normalizeHost(r.Host, r.TLS != nil)] {
		writeErr(w, http.StatusMisdirectedRequest, "bad_host", "Host header not allowed (DNS rebinding protection)")
		return
	}
	// The one-time device links: no session, their own checks (claim.go).
	if strings.HasPrefix(r.URL.Path, claimPrefix) {
		s.serveClaim(w, r)
		return
	}
	// Device catalog credentials grant only this exact read-only route. This
	// bypasses neither the Host/TLS checks nor any administrator API session.
	if r.URL.Path == devicecatalog.Path {
		s.serveDeviceCatalog(w, r)
		return
	}
	if !safeMethod(r.Method) {
		if msg := s.crossSite(r); msg != "" {
			s.cfg.Logf("console: refused %s %s from %s: %s", r.Method, r.URL.Path, clientIP(r), msg)
			writeErr(w, http.StatusForbidden, "csrf", msg)
			return
		}
		if r.ContentLength != 0 && !isJSON(r.Header.Get("Content-Type")) {
			writeErr(w, http.StatusUnsupportedMediaType, "content_type", "request body must be application/json")
			return
		}
	}
	if !api {
		s.serveStatic(w, r)
		return
	}
	if !s.st.HasAdminPassword() {
		writeErr(w, http.StatusServiceUnavailable, "setup_required",
			"no admin password is set: stop LazyWolf, run 'lazywolf passwd', then start it again")
		return
	}
	authed := false
	if r.URL.Path == "/api/warnings/events" {
		if c, err := r.Cookie(SessionCookie); err == nil {
			if key, ok := tokenKey(c.Value); ok {
				_, _, authed = s.sess.watch(key)
			}
		}
	} else {
		authed = s.isPublic(r) || s.authed(r)
	}
	if !authed {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return
	}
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
	self := normalizeHost(r.Host, r.TLS != nil)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if o := r.Header.Get("Origin"); o != "" {
		if !sameOrigin(o, scheme, self, r.TLS != nil) {
			return "cross-origin request"
		}
	} else if ref := r.Header.Get("Referer"); ref != "" {
		if !sameOrigin(ref, scheme, self, r.TLS != nil) {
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
	return r.URL.Path == "/api/login" && r.Method == http.MethodPost
}

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(SessionCookie)
	return err == nil && s.sess.touch(c.Value)
}

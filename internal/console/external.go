package console

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

// ExternalEntry is an opaque relay of the home's own TLS connection.
// Address includes the public TCP port. Ready reports whether the home
// currently has a registered listener there. It must be concurrency safe.
type ExternalEntry struct {
	Address string
	Ready   func() bool
}

func (cfg *Config) configureExternal() error {
	if cfg.External == nil && cfg.ExternalSource == nil {
		return nil
	}
	if cfg.External != nil && cfg.ExternalSource != nil {
		return errors.New("console: choose static or dynamic external entry")
	}
	if !cfg.TLS || cfg.TLSInfo == nil {
		return errors.New("console: external entry requires HTTPS and a home certificate")
	}
	pin, err := tlspin.Parse(cfg.TLSInfo.SPKISHA256)
	if err != nil || pin.IsZero() || pin.String() != cfg.TLSInfo.SPKISHA256 {
		return errors.New("console: invalid home certificate pin for external entry")
	}
	if cfg.External != nil {
		e := *cfg.External
		cfg.External = &e
		_, err = cfg.externalEntry()
		return err
	}
	return nil
}

// Take a single snapshot for the entire operation. In particular, changing
// pairings must not mix one host's URL and another host's credential.
func (cfg *Config) externalEntry() (*ExternalEntry, error) {
	e := cfg.External
	if cfg.ExternalSource != nil {
		e = cfg.ExternalSource()
	}
	if e == nil {
		return nil, nil
	}
	if e.Ready == nil || devicecatalog.ValidateOrigin("https://"+e.Address) != nil {
		return nil, errors.New("console: invalid external entry")
	}
	for _, host := range cfg.Hosts {
		if strings.EqualFold(normalizeHost(host, true), e.Address) {
			return nil, errors.New("console: external entry must be separate from administrative hosts")
		}
	}
	return e, nil
}

func (s *Server) externalEnabled() bool {
	return store.NormConnectPath(s.st.Settings().ConnectPath) == store.ConnectPathEnhanced &&
		s.st.HasRelaySecret()
}

func (s *Server) relayInvites() bool {
	e, _ := s.cfg.externalEntry()
	return e != nil && s.externalEnabled()
}

// Bind a link to its issuing entry without persisting any new credential.
// A public code cannot be redeemed for a downloaded private key locally,
// and a local link never authorizes disclosure of the relay secret.
func claimTokenHash(token string, entry *ExternalEntry) string {
	if entry != nil {
		token = "external\x00" + strings.ToLower(entry.Address) + "\x00" + token
	}
	return store.HashClaimToken(token)
}

// DeviceHandler runs only *after* end-to-end TLS termination at home. Never
// delegate to Handler, even with a valid admin cookie or an agent bearer.
// Readiness gates new invites, not active requests that used up the last
// waiting connection.
func (s *Server) DeviceHandler() http.Handler {
	return http.HandlerFunc(s.serveExternal)
}

func (s *Server) serveExternal(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	e, _ := s.cfg.externalEntry()
	if e == nil || r.TLS == nil || !(strings.EqualFold(r.Host, e.Address) || strings.EqualFold(r.Host+":443", e.Address)) {
		writeErr(w, http.StatusMisdirectedRequest, "bad_host", "device entry requires its own HTTPS address")
		return
	}
	if !validDeviceRequest(r) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "invalid device request")
		return
	}
	// The relay forwards encrypted bytes, never trusted HTTP headers. A
	// loopback peer here is not the admin's trusted HTTP reverse proxy.
	r = r.Clone(r.Context())
	for name := range r.Header {
		if forwardingHeader(name) {
			delete(r.Header, name)
		}
	}
	claim := strings.HasPrefix(r.URL.Path, claimPrefix)
	r = requestWithConsoleMount(r)
	if claim || r.URL.Path == devicecatalog.PurposePath || r.URL.Path == devicecatalog.SharePath {
		var finish func()
		w, r, finish = s.beginAudit(w, r)
		defer finish()
	}
	if claim {
		s.serveClaim(w, r, e)
		return
	}
	if !s.serveDeviceAPI(w, r, false) {
		http.NotFound(w, r)
	}
}

func forwardingHeader(name string) bool {
	n := strings.ToLower(name)
	return n == "forwarded" || n == "via" || n == "x-real-ip" || n == "x-forwarded" ||
		strings.HasPrefix(n, "x-forwarded-") || n == "x-original-url" || n == "x-rewrite-url"
}

func validDeviceRequest(r *http.Request) bool {
	u := r.URL
	if u.Host != "" || u.Scheme != "" || u.User != nil || u.Opaque != "" || u.Fragment != "" ||
		u.RawPath != "" || u.ForceQuery || !strings.HasPrefix(u.Path, "/") || r.RequestURI != u.RequestURI() ||
		strings.ContainsAny(u.Path, "%\\") || strings.Contains(r.RequestURI, "%") {
		return false
	}
	path := stripConsoleMount(u.Path)
	if u.RawQuery != "" {
		since, ok := strings.CutPrefix(u.RawQuery, "since=")
		n, err := strconv.ParseUint(since, 10, 64)
		if path != devicecatalog.StreamPath || !ok || err != nil || strconv.FormatUint(n, 10) != since {
			return false
		}
	}
	up := r.Header.Values("Upgrade")
	if len(up) != 0 || headerHasToken(strings.Join(r.Header.Values("Connection"), ","), "Upgrade") {
		return (path == devicecatalog.StreamPath || path == devicecatalog.WindowPath) &&
			r.Method == http.MethodGet && len(up) == 1 && strings.EqualFold(up[0], "websocket") &&
			headerHasToken(r.Header.Get("Connection"), "Upgrade")
	}
	return r.Method != http.MethodConnect && r.Method != http.MethodTrace
}

// Only endpoints authenticated by the device credential belong here.
// None may invoke the console's administrative or agent muxes.
func (s *Server) serveDeviceAPI(w http.ResponseWriter, r *http.Request, escaped bool) bool {
	switch r.URL.Path {
	case devicecatalog.WindowPath:
		s.serveDeviceWindow(w, r, escaped)
	case devicecatalog.SharePath:
		s.serveDeviceShares(w, r, escaped)
	case devicecatalog.PurposePath:
		s.serveDevicePurpose(w, r)
	case devicecatalog.Path:
		s.serveDeviceCatalog(w, r)
	case devicecatalog.StreamPath:
		// Both device streams use the same published WebSocket route. Never
		// choose a bearer type from an ambiguous or unknown capability.
		values := r.Header.Values(devicecatalog.PurposeHeader)
		switch {
		case len(values) == 0 || len(values) == 1 && values[0] == "1":
			s.serveDeviceCatalogStream(w, r)
		case len(values) == 1 && (values[0] == devicecatalog.PurposeWatchHeaderValue || values[0] == devicecatalog.ShareWatchHeaderValue):
			s.serveDevicePurposeStream(w, r, escaped)
		default:
			writeErr(w, http.StatusBadRequest, "invalid_request", "invalid device stream type")
		}
	case devicecatalog.PunchPath:
		s.servePunchEndpoints(w, r)
	default:
		if !strings.HasPrefix(r.URL.Path, deviceUpdatesPath) {
			return false
		}
		s.serveDeviceUpdate(w, r)
	}
	return true
}

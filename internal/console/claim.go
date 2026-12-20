package console

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/clientconf"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

// Device claims (plan section 5.2/5.3).
//
// The admin opens a claim for a pending device (POST
// /api/devices/{id}/claims). Delivery generates the device key pair here,
// stores only the public key (the same store mutation marks the claim
// used and activates the device), writes the full client config into a
// buffer and wipes the buffer and the private key after the response.
//
//   - kind "link": a one-time URL /claim/<token> for a PC on the LAN.
//     GET shows a confirmation page (no side effect, so link previews and
//     prefetchers cannot burn it); its POST consumes the token and
//     answers with the .conf as a download (or, in the client-key mode of
//     claimkey.go, takes the client's public key and answers with JSON
//     without any private key). The token (32 random bytes)
//     is the capability: it is shown once in the creation response, only
//     its SHA-256 is stored, and it never appears in a log line. Over
//     HTTPS the creation response also carries each link with the TLS
//     pin as a lazywolf://claim URI (internal/claimuri) and its QR code,
//     for the phone app; the /claim/ protocol itself is the same.
//   - kind "qr" in an admin session: the admin fetches the config through the
//     authenticated API (which consumes the claim) and the console shows
//     it as a QR code (QREncoder, by default go-qrcode; see qr.go), with
//     the config text as a fallback.
//   - kind "qr" from an assistant: an app-only link with a pinned QR.
//     The phone supplies its own key. No admin delivery step is involved.

// QREncoder renders config text as a PNG QR code.
type QREncoder interface {
	EncodePNG(text []byte) ([]byte, error)
}

// ClaimLimits limits the public /claim/ endpoint per client address.
type ClaimLimits struct {
	Requests int           // requests per Window (GET and POST)
	Window   time.Duration //
	Failures int           // invalid / expired / used tokens per Lockout before the address is refused
	Lockout  time.Duration //
}

// DefaultClaimLimits: 20 requests a minute; 10 bad tokens lock an address
// out for 10 minutes.
var DefaultClaimLimits = ClaimLimits{Requests: 20, Window: time.Minute, Failures: 10, Lockout: 10 * time.Minute}

type claimLimiter struct {
	mu  sync.Mutex
	lim ClaimLimits
	m   map[string]*claimIP
}

type claimIP struct {
	winStart  time.Time
	n         int
	failStart time.Time
	fails     int
}

func newClaimLimiter(l ClaimLimits) *claimLimiter {
	return &claimLimiter{lim: l, m: map[string]*claimIP{}}
}

// allow counts one request from ip and reports whether to serve it.
func (l *claimLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[ip]
	if e == nil {
		if len(l.m) >= maxTrackedIPs { // prune lazily; refuse if still full
			for k, v := range l.m {
				if now.Sub(v.winStart) >= l.lim.Window && now.Sub(v.failStart) >= l.lim.Lockout {
					delete(l.m, k)
				}
			}
			if len(l.m) >= maxTrackedIPs {
				return false
			}
		}
		e = &claimIP{}
		l.m[ip] = e
	}
	if now.Sub(e.winStart) >= l.lim.Window {
		e.winStart, e.n = now, 0
	}
	e.n++
	if e.fails >= l.lim.Failures && now.Sub(e.failStart) < l.lim.Lockout {
		return false
	}
	return e.n <= l.lim.Requests
}

// fail records a bad token from ip.
func (l *claimLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[ip]
	if e == nil {
		return
	}
	if now.Sub(e.failStart) >= l.lim.Lockout {
		e.failStart, e.fails = now, 0
	}
	e.fails++
}

const (
	claimPrefix   = "/claim/"
	appQRDomain   = "app-qr\x00" // separate local client-key-only claims from config downloads
	tokenBytes    = 32
	tokenLen      = 43 // base64url, no padding
	maxClaimForm  = 1 << 10
	confMediaType = "application/octet-stream"
)

func newToken() (string, error) {
	var b [tokenBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tok := tokenEncoding.EncodeToString(b[:])
	clear(b[:])
	return tok, nil
}

// validTokenFormat accepts only the canonical spelling of 32 bytes in
// base64url (see tokenEncoding). The claim is found by the hash of the
// token text, so a non-canonical spelling of a real token never matched;
// now it is refused up front as malformed.
func validTokenFormat(t string) bool {
	if len(t) != tokenLen {
		return false
	}
	var b [tokenBytes]byte
	n, err := tokenEncoding.Decode(b[:], []byte(t))
	clear(b[:])
	return err == nil && n == tokenBytes
}

// ---- admin API ----

type claimView struct {
	ID         string     `json:"id"`
	DeviceID   string     `json:"device_id"`
	DeviceName string     `json:"device_name"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	UsedAt     *time.Time `json:"used_at,omitempty"`
	UsedFrom   string     `json:"used_from,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func (s *Server) claimView(c store.Claim) claimView {
	name := ""
	if d, err := s.st.Device(c.DeviceID); err == nil {
		name = d.Name
	}
	return claimView{ID: c.ID, DeviceID: c.DeviceID, DeviceName: name, Kind: string(c.Kind), Status: string(c.Status(s.cfg.Now())),
		CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, UsedAt: c.UsedAt, UsedFrom: c.UsedFrom, RevokedAt: c.RevokedAt}
}

// createdClaim is the creation response; the link fields are only ever
// sent here, once.
type createdClaim struct {
	claimView
	Path string   `json:"path,omitempty"` // /claim/<token>
	URLs []string `json:"urls,omitempty"` // Path on each console address a LAN PC can use
	Note string   `json:"note,omitempty"`
	// Over HTTPS: the console certificate, to check the browser warning
	// and for 'client claim -tls-spki-sha256'.
	TLS *TLSInfo `json:"tls,omitempty"`
	// Over HTTPS with a known pin: for each URLs entry the lazywolf://
	// claim URI (internal/claimuri: link + pin) and its QR code, for the
	// phone app to scan instead of typing both.
	QRs     []claimQR `json:"qrs,omitempty"`
	AppOnly bool      `json:"app_only,omitempty"`
}

// claimQR is one link as a scannable claim URI.
type claimQR struct {
	URL string `json:"url"`
	URI string `json:"uri"`
	PNG []byte `json:"png,omitempty"` // base64 in JSON; absent if it could not be drawn
	// Loopback: the URL is this PC only; a phone cannot reach it.
	Loopback bool `json:"loopback,omitempty"`
}

func (s *Server) restartPending(w http.ResponseWriter) bool {
	if p := s.settingsView().PendingRestart; len(p) > 0 {
		writeErr(w, http.StatusConflict, "restart_pending",
			"settings "+strings.Join(p, ", ")+" are saved but not running yet; restart LazyWolf before issuing a device config")
		return true
	}
	return false
}

func (s *Server) createClaim(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind store.ClaimKind `json:"kind"`
	}
	if !decode(w, r, &req, maxBody) {
		return
	}
	if req.Kind != store.ClaimLink && req.Kind != store.ClaimQR {
		writeErr(w, http.StatusBadRequest, "invalid", `kind must be "link" or "qr"`)
		return
	}
	if s.restartPending(w) {
		return
	}
	appQR := req.Kind == store.ClaimQR && isAgentAPI(r)
	if appQR {
		req.Kind = store.ClaimLink
	}
	external, entryErr := s.cfg.externalEntry()
	if req.Kind == store.ClaimLink && (entryErr != nil || external != nil && (!s.externalEnabled() || !external.Ready())) {
		writeErr(w, http.StatusServiceUnavailable, "relay_unavailable", "家庭主机尚未连上中继，请稍后再试。")
		return
	}
	relayLink := req.Kind == store.ClaimLink && external != nil
	var out createdClaim
	var tok, hash string
	var err error
	if req.Kind == store.ClaimLink {
		if tok, err = newToken(); err != nil {
			s.storeErr(w, "create claim", err)
			return
		}
		hash = claimTokenHash(tok, external)
		if appQR {
			// Creating a claim revokes the previous one. Render and validate
			// the new QR first, before changing the endpoint or claim store.
			s.prepareClaimLink(&out, tok, external, true)
			if r.Context().Err() != nil {
				writeErr(w, http.StatusRequestTimeout, "request_canceled", "请求已取消，未创建新邀请。")
				return
			}
			if len(out.QRs) == 0 {
				writeErr(w, http.StatusConflict, "qr_unavailable", "无法生成扫码邀请，请检查手机可访问的 HTTPS 地址和证书。")
				return
			}
			if external == nil {
				hash = store.HashClaimToken(appQRDomain + tok)
			}
		}
	}
	if !s.agentPermissionsCurrent(w, r) {
		return
	}
	if !relayLink {
		if err := s.ensureConnectEndpoint(); err != nil {
			s.storeErr(w, "create claim", err)
			return
		}
	}
	var c store.Claim
	if agent, ok := agentTokenFrom(r); ok {
		c, err = s.st.CreateClaimAsAgent(r.PathValue("id"), req.Kind, hash, clientIP(r), relayLink, agent)
	} else if relayLink {
		c, err = s.st.CreateRelayClaim(r.PathValue("id"), hash, clientIP(r))
	} else {
		c, err = s.st.CreateClaim(r.PathValue("id"), req.Kind, hash, clientIP(r))
	}
	if err != nil {
		auditStoreError(r, err, r.PathValue("id"), "", "")
		s.storeErr(w, "create claim", err)
		return
	}
	auditCommitted(r, c.DeviceID, "", c.ID)
	out.claimView = s.claimView(c)
	s.cfg.Logf("console: %s claim %s opened for device %q (expires %s)", c.Kind, c.ID, out.DeviceName, c.ExpiresAt.Format(time.RFC3339))
	if tok != "" && !appQR {
		s.prepareClaimLink(&out, tok, external, false)
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) prepareClaimLink(out *createdClaim, tok string, external *ExternalEntry, requireQR bool) {
	out.Path = claimPrefix + tok
	out.AppOnly = external != nil || requireQR
	if external != nil {
		// The public relay passes through the home's TLS handshake.
		// Never probe its certificate or infer an administrative proxy.
		out.URLs = []string{"https://" + external.Address + out.Path}
		out.TLS = s.cfg.TLSInfo
	} else {
		out.URLs, out.Note = s.claimURLs(out.Path)
	}
	if !s.cfg.TLS {
		return
	}
	out.QRs, out.TLS = s.claimQRs(out.URLs, out.TLS, requireQR)
	if requireQR {
		out.Note = ""
		out.URLs = nil
		for _, qr := range out.QRs {
			out.URLs = append(out.URLs, qr.URL)
		}
	} else if external == nil && hasPublicClaimURL(s.advertisedHosts(), out.URLs) && len(out.QRs) == 0 {
		if out.Note != "" {
			out.Note += "; "
		}
		out.Note += "could not read the certificate at the public claim address, so no app invite was issued; check that the reverse proxy is reachable and try again"
	}
}

// claimQRs turns each link into a claim URI with its QR code. The URI
// holds the token, so like the links it is only in the creation response.
// The pin is the certificate the phone will see at that URL, not
// necessarily the console listen certificate (a reverse proxy may
// terminate TLS with a different cert).
func (s *Server) claimQRs(urls []string, pinned *TLSInfo, requireQR bool) ([]claimQR, *TLSInfo) {
	var out []claimQR
	var first *TLSInfo
	for _, l := range urls {
		info := pinned
		if info == nil {
			info, _ = s.tlsForClaimURL(l)
		}
		if info == nil || info.SPKISHA256 == "" {
			continue
		}
		if !requireQR && first == nil {
			// A plain link can still use the certificate without an app URI.
			first = info
		}
		uri, err := claimuri.Build(l, info.SPKISHA256)
		if err != nil {
			continue
		}
		u, _ := url.Parse(l) // Build has checked it
		q := claimQR{URL: l, URI: uri, Loopback: claimuri.IsLoopbackHost(u.Hostname())}
		if requireQR && q.Loopback {
			continue
		}
		q.PNG, err = s.qr.EncodePNG([]byte(uri))
		if err != nil {
			q.PNG = nil
		}
		if requireQR && len(q.PNG) == 0 {
			continue
		}
		if first == nil {
			first = info
		}
		out = append(out, q)
	}
	return out, first
}

// pinnedCert is a cached public-URL certificate (reverse-proxy TLS).
type pinnedCert struct {
	info  *TLSInfo
	until time.Time
}

const publicPinCacheTTL = time.Hour

func hasPublicClaimURL(hosts, urls []string) bool {
	listenPort, ok := listenPortFromHosts(hosts)
	if !ok {
		return false
	}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if port != listenPort {
			return true
		}
	}
	return false
}

// tlsForClaimURL is the certificate a client sees at rawURL. The
// console listen port uses TLSInfo; any other port (a reverse proxy)
// is looked up or probed.
func (s *Server) tlsForClaimURL(rawURL string) (*TLSInfo, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, nil
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	listenPort, _ := listenPortFromHosts(s.cfg.Hosts)
	if listenPort != "" && port == listenPort {
		if s.cfg.TLSInfo == nil || s.cfg.TLSInfo.SPKISHA256 == "" {
			return nil, nil
		}
		return s.cfg.TLSInfo, nil
	}
	return s.publicCert(net.JoinHostPort(host, port), host)
}

func (s *Server) publicCert(hostport, serverName string) (*TLSInfo, error) {
	now := s.cfg.Now()
	s.pinMu.Lock()
	if e, ok := s.pinCache[hostport]; ok && now.Before(e.until) {
		info := e.info
		s.pinMu.Unlock()
		return info, nil
	}
	s.pinMu.Unlock()

	var info *TLSInfo
	var err error
	if f := s.cfg.CertForURL; f != nil {
		info, err = f(hostport)
	} else {
		info, err = s.probePublicCert(hostport, serverName)
	}
	if err != nil {
		s.cfg.Logf("console: TLS pin for %s: %v", hostport, err)
		return nil, err
	}
	if info == nil || info.SPKISHA256 == "" {
		return nil, nil
	}
	until := now.Add(publicPinCacheTTL)
	if !info.NotAfter.IsZero() && info.NotAfter.Before(until) {
		until = info.NotAfter
	}
	s.pinMu.Lock()
	if s.pinCache == nil {
		s.pinCache = map[string]pinnedCert{}
	}
	s.pinCache[hostport] = pinnedCert{info: info, until: until}
	s.pinMu.Unlock()
	return info, nil
}

func (s *Server) probePublicCert(hostport, serverName string) (*TLSInfo, error) {
	_, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs := []string{hostport}
	if !claimuri.IsLoopbackHost(serverName) {
		addrs = append(addrs, net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port))
	}
	var last error
	for _, addr := range addrs {
		cert, err := tlspin.Probe(ctx, addr, serverName)
		if err != nil {
			last = err
			continue
		}
		return tlsInfoFromCert(cert), nil
	}
	if last == nil {
		last = errors.New("no address to probe")
	}
	return nil, last
}

func tlsInfoFromCert(cert *x509.Certificate) *TLSInfo {
	return &TLSInfo{
		CertSHA256: certFingerprint(cert.Raw),
		SPKISHA256: tlspin.Of(cert).String(),
		NotAfter:   cert.NotAfter,
	}
}

func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// claimURLs lists the link on every console address a LAN PC could use
// (loopback and link-local left out, unless that is all there is).
//
// If any advertised host uses a port other than the console listen
// port (a reverse proxy such as https://name:8443 in front of :7660),
// only those public URLs are returned, so family invites do not point
// at the self-signed listen address.
func (s *Server) claimURLs(path string) ([]string, string) {
	scheme := "http://"
	if s.cfg.TLS {
		scheme = "https://"
	}
	listenPort, _ := listenPortFromHosts(s.cfg.Hosts)
	var lan, local, public []string
	for _, h := range s.advertisedHosts() {
		host, port, err := net.SplitHostPort(h)
		if err != nil {
			continue
		}
		u := scheme + h + path
		if a, err := netip.ParseAddr(host); err == nil && a.IsLinkLocalUnicast() {
			continue
		}
		if claimuri.IsLoopbackHost(host) {
			local = append(local, u)
			continue
		}
		if listenPort != "" && port != listenPort {
			public = append(public, u)
			continue
		}
		lan = append(lan, u)
	}
	if len(public) > 0 {
		return public, ""
	}
	switch {
	case len(lan) == 0:
		return local, "the console listens on this PC only, so the link works only here; start LazyWolf with -allow-lan to open it from another PC"
	case !s.cfg.TLS:
		return lan, "plain HTTP (-insecure-http): configs are handed out only to a browser on this PC; restart without -insecure-http (HTTPS) to claim from another PC"
	}
	if t := s.cfg.TLSInfo; t != nil {
		return lan, "the console uses a self-signed certificate: check that the browser shows certificate SHA-256 fingerprint " + t.CertSHA256 +
			" before downloading; for 'lazywolf client claim' pass -tls-spki-sha256 " + t.SPKISHA256
	}
	return lan, "the console uses a self-signed certificate: check that the browser shows the fingerprint printed at LazyWolf start before downloading"
}

// listenPortFromHosts returns the console listen port from a loopback
// host:port in Hosts (AllowedHosts always includes one).
func listenPortFromHosts(hosts []string) (string, bool) {
	for _, h := range hosts {
		host, port, err := net.SplitHostPort(h)
		if err != nil || port == "" {
			continue
		}
		if claimuri.IsLoopbackHost(host) {
			return port, true
		}
	}
	return "", false
}

func (s *Server) listClaims(w http.ResponseWriter, _ *http.Request) {
	cs := s.st.Claims()
	out := make([]claimView, 0, len(cs))
	for i := len(cs) - 1; i >= 0; i-- { // newest first
		out = append(out, s.claimView(cs[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) revokeClaim(w http.ResponseWriter, r *http.Request) {
	c, err := s.st.RevokeClaim(r.PathValue("id"))
	if err != nil {
		auditStoreError(r, err, "", "", r.PathValue("id"))
		s.storeErr(w, "revoke claim", err)
		return
	}
	auditCommitted(r, c.DeviceID, "", c.ID)
	s.cfg.Logf("console: claim %s revoked", c.ID)
	writeJSON(w, http.StatusOK, s.claimView(c))
}

// deliverQR consumes a QR claim and returns the full config. The response
// is assembled in a buffer that is wiped after writing.
func (s *Server) deliverQR(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if plainLAN(r) {
		s.cfg.Logf("console: QR claim %s refused: requested over plain HTTP from %s (-insecure-http); the claim stays open", id, clientIP(r))
		writeErr(w, http.StatusForbidden, "insecure_transport",
			"the console runs over plain HTTP (-insecure-http): device configs are handed out only on this PC; open the console here, or restart without -insecure-http")
		return
	}
	if s.restartPending(w) {
		return
	}
	conf, dl, err := s.deliver(func(pub string) (store.Delivery, error) {
		delivery, err := s.st.ConsumeQRClaim(id, pub, clientIP(r))
		if err == nil {
			auditCommitted(r, delivery.Device.ID, "", delivery.Claim.ID)
		} else {
			auditStoreError(r, err, "", "", id)
		}
		return delivery, err
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrClaimUnknown):
			writeErr(w, http.StatusNotFound, "not_found", "no such claim")
		case errors.Is(err, store.ErrClaimExpired), errors.Is(err, store.ErrClaimUsed), errors.Is(err, store.ErrClaimRevoked):
			s.cfg.Logf("console: QR claim %s refused: %v", id, err)
			writeErr(w, http.StatusGone, "claim_closed", err.Error())
		default:
			s.storeErr(w, "deliver claim", err)
		}
		return
	}
	defer clear(conf)
	type qrInfo struct {
		Available bool   `json:"available"`
		Message   string `json:"message,omitempty"`
	}
	meta := struct {
		Claim    claimView `json:"claim"`
		Filename string    `json:"filename"`
		QR       qrInfo    `json:"qr"`
	}{Claim: s.claimView(dl.Claim), Filename: confName(dl.Device)}
	png, qerr := s.qr.EncodePNG(conf)
	defer clear(png)
	if qerr != nil {
		meta.QR.Message = qerr.Error()
	} else {
		meta.QR.Available = true
	}
	head, err := json.Marshal(meta)
	if err != nil {
		s.storeErr(w, "deliver claim", err)
		return
	}
	buf := make([]byte, 0, len(head)+2*len(conf)+len(png)*4/3+64)
	defer func() { clear(buf[:cap(buf)]) }()
	buf = append(buf, head[:len(head)-1]...)
	buf = append(buf, `,"config":`...)
	buf = appendJSONString(buf, conf)
	if qerr == nil {
		buf = append(buf, `,"qr_png_base64":"`...)
		buf = base64.StdEncoding.AppendEncode(buf, png)
		buf = append(buf, '"')
	}
	buf = append(buf, "}\n"...)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
	s.writeClaimResponse(w, buf, "QR", dl.Claim.ID, clientIP(r))
}

// A consumed claim activates the device before the response is written. A
// successful server-side write does not prove that the client received or
// saved the secret, and a failed or short write cannot undo that commit.
// Do not log the write error: it could contain response data.
func (s *Server) writeClaimResponse(w http.ResponseWriter, body []byte, kind, claimID, ip string) {
	w.WriteHeader(http.StatusOK)
	n, err := w.Write(body)
	if err != nil || n != len(body) {
		s.cfg.Logf("console: claim %s (%s) from %q: response write incomplete; device is active; verify delivery and revoke before reissuing", claimID, kind, ip)
		return
	}
	s.cfg.Logf("console: claim %s (%s) from %q: server response write completed; device is active; client receipt unconfirmed", claimID, kind, ip)
}

// deliver generates the device key pair, consumes the claim with its
// public key and returns the config text. The caller wipes the text;
// every other copy of a secret is wiped here.
func (s *Server) deliver(consume func(pub string) (store.Delivery, error)) ([]byte, store.Delivery, error) {
	priv, err := keys.NewPrivateKey()
	if err != nil {
		return nil, store.Delivery{}, err
	}
	defer priv.Zero()
	pub, err := priv.PublicKey()
	if err != nil {
		return nil, store.Delivery{}, err
	}
	dl, err := consume(pub.String())
	if err != nil {
		return nil, store.Delivery{}, err
	}
	defer dl.PSK.Zero()
	c := clientconf.FromDelivery(&priv, &dl)
	defer c.Zero()
	conf := c.Append(make([]byte, 0, 512))
	dl.PSK = keys.PresharedKey{}
	return conf, dl, nil
}

// confName is the download name: lw-<ascii name>.conf (the WireGuard
// Windows app uses it as the tunnel name, at most 32 characters).
func confName(d store.Device) string {
	var b strings.Builder
	for _, r := range d.Name {
		if b.Len() >= 15 {
			break
		}
		if 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		b.WriteString(strings.TrimPrefix(d.ID, "dev_"))
		if b.Len() > 8 {
			s := b.String()[:8]
			b.Reset()
			b.WriteString(s)
		}
	}
	return "lw-" + b.String() + ".conf"
}

// appendJSONString appends s as a JSON string literal.
func appendJSONString(dst, s []byte) []byte {
	const hexd = "0123456789abcdef"
	dst = append(dst, '"')
	for _, c := range s {
		switch {
		case c == '"' || c == '\\':
			dst = append(dst, '\\', c)
		case c == '\n':
			dst = append(dst, '\\', 'n')
		case c < 0x20 || c == '<' || c == '>' || c == '&':
			dst = append(dst, '\\', 'u', '0', '0', hexd[c>>4], hexd[c&15])
		default:
			dst = append(dst, c)
		}
	}
	return append(dst, '"')
}

// ---- public one-time link ----

// The style is fixed source text. Its exact bytes are hashed into the CSP;
// there is no inline-script permission or permissive style directive.
const claimPageStyle = `
:root{color-scheme:light dark;--bg:#fafafa;--elevated:#f6f6f7;--card:#fff;--soft:#eff6ff;--ink:#0a0a0b;--muted:#52525b;--line:#dcdce1;--hairline:#e6e6ea;--brand-mark:#f6821f;--brand:#1d63f0;--brand-hover:#1d4ed8;--link:#1d4ed8;--shadow:0 1px 3px rgba(9,9,11,.05)}
@media(prefers-color-scheme:dark){:root{--bg:#0a0a0b;--elevated:#111113;--card:#1c1c1f;--soft:#172554;--ink:#fafafa;--muted:#a1a1aa;--line:#36363c;--hairline:#27272a;--brand:#2563eb;--brand-hover:#1d4ed8;--link:#60a5fa;--shadow:0 2px 8px rgba(0,0,0,.45)}}
*{box-sizing:border-box}
body{margin:0;min-height:100dvh;display:grid;place-items:center;padding:28px 16px;background:var(--bg);color:var(--ink);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei UI","Microsoft YaHei",sans-serif;-webkit-font-smoothing:antialiased}
.page{width:min(100%,456px)}
.brand{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:20px;font-weight:650}
.mark{display:grid;place-items:center;width:38px;height:38px;border-radius:8px;background:var(--brand-mark);color:#fff;font-size:16px}
.brand small{display:block;color:var(--muted);font-size:10px;line-height:1.15;letter-spacing:.18em}
.card{padding:0 26px 26px;background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:var(--shadow);overflow:hidden}
.eyebrow{margin:0 -26px 20px;padding:10px 26px;background:var(--elevated);border-bottom:1px solid var(--hairline);color:var(--muted);font-size:12px;font-weight:600;letter-spacing:.04em}
h1{margin:0;font-size:23px;font-weight:650;line-height:1.32;letter-spacing:-.02em}
.device{display:inline-flex;align-items:center;gap:6px;margin-top:14px;padding:4px 12px;border-radius:999px;background:var(--soft);border:1px solid var(--hairline);color:var(--link);overflow-wrap:anywhere;font-size:14px;font-weight:600}
.device::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.guide{margin:16px 0 0;color:var(--muted);font-size:14px}
.message{margin:14px 0 0;color:var(--muted);font-size:14px;overflow-wrap:anywhere}
.alt{margin-top:22px;padding-top:14px;border-top:1px solid var(--hairline)}
.alt summary{cursor:pointer;list-style:none;color:var(--muted);font-size:13px;font-weight:600}
.alt summary::-webkit-details-marker{display:none}
.alt summary::before{content:"› ";font-size:16px}
.alt[open] summary{color:var(--ink)}
.meta{margin:10px 0 14px;color:var(--muted);font-size:12px}
form{margin:0}
button{display:block;width:100%;min-height:44px;border:1px solid var(--brand-hover);border-radius:8px;background:var(--brand);color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,.24),0 1px 2px rgba(0,0,0,.08);font:inherit;font-size:14px;font-weight:600;cursor:pointer}
button:hover{background:var(--brand-hover)}
button:focus-visible,summary:focus-visible{outline:2px solid #3b82f6;outline-offset:2px}
.notes{margin-top:14px;color:var(--muted);font-size:12px;line-height:1.6}
.notes p{margin:0}
.notes p+p{margin-top:8px}
@media(forced-colors:active){.card,.device,button{border:1px solid ButtonBorder}}
@media(max-width:480px){.card{padding:0 20px 22px}.eyebrow{margin-inline:-20px;padding-inline:20px}h1{font-size:21px}}
`

func claimStyleCSP() string {
	sum := sha256.Sum256([]byte(claimPageStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
}

var claimPageCSP = claimStyleCSP()

var claimPage = template.Must(template.New("claim").Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><meta name="referrer" content="no-referrer"><meta name="robots" content="noindex">
<title>懒狼 · 接受邀请</title><style>` + claimPageStyle + `</style></head>
<body><main class="page">
<div class="brand"><span class="mark" aria-hidden="true">狼</span><span>懒狼<small>LAZYWOLF</small></span></div>
<section class="card">
{{if .Device}}<p class="eyebrow">设备连接邀请</p><h1>请在懒狼 App 里打开</h1>
<span class="device">{{.Device}}</span>
<p class="guide">请用手机上的懒狼扫描家人出示的二维码，或复制本页链接到客户端粘贴即可连接。</p>
{{if not .AppOnly}}<details class="alt"><summary>使用系统连接软件</summary>
<p class="meta">单次有效 · 约 {{.Minutes}} 分钟后过期</p>
<form method="post"><input type="hidden" name="confirm" value="1"><button type="submit">下载配置文件</button></form>
<div class="notes"><p>配置文件含私钥，导入 WireGuard 后请立即删除文件，不要转发给他人。</p>
<p>提交后链接可能失效；若没有拿到文件，请让家人重新出示邀请。</p></div>
</details>{{end}}
{{else}}<p class="eyebrow">设备连接邀请</p><h1>暂时无法接受邀请</h1><p class="message">{{.Message}}</p>{{end}}
</section></main></body></html>
`))

type claimPageData struct {
	AppOnly bool
	Device  string
	Minutes int
	Message string
}

const (
	msgOfficePaused = "「访问与共享」邀请已暂停。请联系管理员开启增强模式。"
	msgInvalid      = "此链接无效、已过期或已被使用。请让家人再出示一次邀请，或向管理员索取新的链接。"
	msgPlainHTTP    = "服务器当前以明文 HTTP 运行，配置文件只能在服务器本机接受邀请。请联系管理员（去掉 -insecure-http 以 HTTPS 运行后再从其他电脑接受邀请）。此链接仍然有效。"
)

// plainLAN reports a request that reached the console over plain HTTP
// (-insecure-http) from another machine. No device config (it holds the
// device's private key and PSK) is handed out over such a connection.
func plainLAN(r *http.Request) bool {
	if r.TLS != nil {
		return false
	}
	ip, err := netip.ParseAddr(clientIP(r))
	return err != nil || !ip.Unmap().IsLoopback()
}

func (s *Server) claimHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", claimPageCSP)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
}

func (s *Server) claimPage(w http.ResponseWriter, code int, d claimPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_ = claimPage.Execute(w, d)
}

// serveClaim handles /claim/<token>. It is reachable without a session,
// only after the listener's own Host check. Unknown,
// expired, used and revoked tokens all get the same 404 page; only the
// log tells them apart, and the log never contains the token.
func (s *Server) serveClaim(w http.ResponseWriter, r *http.Request, external *ExternalEntry) {
	s.claimHeaders(w)
	if external != nil && !s.externalEnabled() {
		writeErr(w, http.StatusServiceUnavailable, "relay_unavailable", "家庭主机未开启增强模式。")
		return
	}
	if s.st.StateUncertain() {
		s.claimPage(w, http.StatusServiceUnavailable, claimPageData{Message: "服务数据状态不确定，请联系管理员。"})
		return
	}
	ip, now := clientIP(r), s.cfg.Now()
	if !s.claimLim.allow(ip, now) {
		w.Header().Set("Retry-After", "60")
		s.claimPage(w, http.StatusTooManyRequests, claimPageData{Message: "请求过于频繁，请稍后再试。"})
		return
	}
	tok, ok := strings.CutPrefix(r.URL.Path, claimPrefix)
	if !ok || !validTokenFormat(tok) {
		s.claimFail(w, ip, r.Method, "malformed token", now)
		return
	}
	if plainLAN(r) {
		// Same answer whatever the token; the claim stays open.
		what := "unknown token"
		if c, err := s.st.LinkClaim(store.HashClaimToken(tok)); err == nil {
			what = "claim " + c.ID
		}
		s.cfg.Logf("console: claim link %s from %s refused: %s over plain HTTP from another machine (-insecure-http); configs go only to this PC or over HTTPS", r.Method, ip, what)
		s.claimPage(w, http.StatusForbidden, claimPageData{Message: msgPlainHTTP})
		return
	}
	// For a direct app QR, accept the domain-separated hash only in the
	// client-key flow. Relay links already have their own app-only domain.
	appOnly := external != nil
	if !appOnly {
		if _, err := s.st.LinkClaim(store.HashClaimToken(appQRDomain + tok)); err == nil {
			tok, appOnly = appQRDomain+tok, true
		}
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		c, err := s.st.LinkClaim(claimTokenHash(tok, external))
		if s.claimQuarantined(w, err, false) {
			return
		}
		if err == nil {
			err = claimStatusErr(c, now)
		}
		if err != nil {
			s.claimFail(w, ip, r.Method, err.Error(), now)
			return
		}
		d, _ := s.st.Device(c.DeviceID)
		if d.Purpose == devicecatalog.PurposeOffice && store.NormConnectPath(s.st.Settings().ConnectPath) != store.ConnectPathEnhanced {
			s.claimPage(w, http.StatusServiceUnavailable, claimPageData{Message: msgOfficePaused})
			return
		}
		mins := int(c.ExpiresAt.Sub(now).Minutes() + 0.999)
		w.Header().Set(claimModeHeader, claimModeClientKey)
		s.claimPage(w, http.StatusOK, claimPageData{Device: d.Name, Minutes: mins, AppOnly: appOnly})
	case http.MethodPost:
		s.claimPost(w, r, tok, ip, now, external, appOnly)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		s.claimPage(w, http.StatusMethodNotAllowed, claimPageData{Message: "不支持的请求。"})
	}
}

// A request can reach the store just as quarantine starts, after the
// handler's initial check. This is a service fault, not an invalid token.
func (s *Server) claimQuarantined(w http.ResponseWriter, err error, jsonReply bool) bool {
	if !errors.Is(err, store.ErrStateQuarantined) {
		return false
	}
	if jsonReply {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "service data is uncertain; do not retry; contact the administrator")
	} else {
		s.claimPage(w, http.StatusServiceUnavailable, claimPageData{Message: "服务数据状态不确定，请勿重试，联系管理员。"})
	}
	return true
}

func claimStatusErr(c store.Claim, now time.Time) error {
	switch c.Status(now) {
	case store.ClaimExpired:
		return errors.New("claim " + c.ID + " expired")
	case store.ClaimUsed:
		return errors.New("claim " + c.ID + " already used")
	case store.ClaimRevoked:
		return errors.New("claim " + c.ID + " revoked")
	}
	return nil
}

// claimFail answers the uniform "invalid link" page and logs why.
func (s *Server) claimFail(w http.ResponseWriter, ip, method, why string, now time.Time) {
	s.claimLim.fail(ip, now)
	s.cfg.Logf("console: claim link %s from %s refused: %s", method, ip, why)
	s.claimPage(w, http.StatusNotFound, claimPageData{Message: msgInvalid})
}

// claimPost consumes the token. The checks before it are defense in
// depth (the token itself is the capability): a urlencoded form with
// confirm=1, and a same-origin request. Under Referrer-Policy no-referrer
// browsers send "Origin: null" for the page's own form post, so "null"
// is accepted only together with Sec-Fetch-Site: same-origin.
func (s *Server) claimPost(w http.ResponseWriter, r *http.Request, tok, ip string, now time.Time, external *ExternalEntry, appOnly bool) {
	refuse := func(why string) {
		s.cfg.Logf("console: claim link POST from %s refused: %s", ip, why)
		s.claimPage(w, http.StatusForbidden, claimPageData{Message: "请求被拒绝：请在本页面上点击下载按钮。"})
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		refuse("not a form post")
		return
	}
	sfs := r.Header.Get("Sec-Fetch-Site")
	if sfs != "" && sfs != "same-origin" {
		refuse("cross-site request (Sec-Fetch-Site " + strconv.Quote(sfs) + ")")
		return
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	switch o := r.Header.Get("Origin"); {
	case o == "":
	case o == "null":
		if sfs != "same-origin" {
			refuse("opaque origin without Sec-Fetch-Site same-origin")
			return
		}
	case !sameOrigin(o, scheme, normalizeHost(r.Host, r.TLS != nil), r.TLS != nil):
		refuse("cross-origin request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxClaimForm)
	if err := r.ParseForm(); err != nil || r.PostForm.Get("confirm") != "1" {
		refuse("missing confirmation")
		return
	}
	if appOnly || clientKeyRequested(r) {
		s.claimPostClientKey(w, r, tok, ip, now, external)
		return
	}
	if p := s.settingsView().PendingRestart; len(p) > 0 {
		s.cfg.Logf("console: claim link POST from %s refused: settings %v wait for a restart", ip, p)
		s.claimPage(w, http.StatusServiceUnavailable, claimPageData{Message: "服务器设置有待重启生效，请联系管理员后再试。"})
		return
	}
	conf, dl, err := s.deliver(func(pub string) (store.Delivery, error) {
		delivery, err := s.st.ConsumeLinkClaim(store.HashClaimToken(tok), pub, ip)
		if err == nil {
			auditCommitted(r, delivery.Device.ID, "", delivery.Claim.ID)
		} else {
			auditStoreError(r, err, "", "", "")
		}
		return delivery, err
	})
	if err != nil {
		if s.claimQuarantined(w, err, false) {
			return
		}
		var uncertain *store.StateWriteUncertainError
		if errors.As(err, &uncertain) {
			s.claimPage(w, http.StatusInternalServerError, claimPageData{Message: "邀请的使用结果不确定，请勿重试，联系管理员停服核对数据。"})
			return
		}
		var committed *store.CommittedError
		if errors.As(err, &committed) {
			s.cfg.Logf("console: claim link POST from %s failed after state commit: %v", ip, err)
			s.claimPage(w, http.StatusServiceUnavailable, claimPageData{Message: "邀请已使用，但配置未交付。请联系管理员撤销设备并重新添加。"})
			return
		}
		switch {
		case errors.Is(err, store.ErrPurposeMode):
			s.claimPage(w, http.StatusServiceUnavailable, claimPageData{Message: msgOfficePaused})
		case errors.Is(err, store.ErrClaimUnknown), errors.Is(err, store.ErrClaimExpired),
			errors.Is(err, store.ErrClaimUsed), errors.Is(err, store.ErrClaimRevoked):
			s.claimFail(w, ip, r.Method, err.Error(), now)
		default:
			s.cfg.Logf("console: claim link POST from %s failed: %v", ip, err)
			s.claimPage(w, http.StatusServiceUnavailable, claimPageData{Message: "服务器暂时无法生成配置，请联系管理员。"})
		}
		return
	}
	defer clear(conf)
	h := w.Header()
	h.Set("Content-Type", confMediaType)
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": confName(dl.Device)}))
	h.Set("Content-Length", strconv.Itoa(len(conf)))
	s.writeClaimResponse(w, conf, "link", dl.Claim.ID, ip)
}

package console

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/clientconf"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/endpoint"
	"lazywolf/internal/keys"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
)

// Client-key claim (lazywolf client claim).
//
// The link-claim POST has a second mode for the LazyWolf client: the
// client generates the device key pair itself and sends only the public
// key, so the device private key never exists on the server or on the
// wire. The request is the same urlencoded form post to /claim/<token>,
// with one more field and a JSON Accept:
//
//	POST /claim/<token>
//	Content-Type: application/x-www-form-urlencoded
//	Accept: application/json
//
//	confirm=1&public_key=<canonical base64 WireGuard public key>
//
// Either marker (a public_key field or Accept: application/json) selects
// this mode, and then both are required, so a client asking for JSON is
// never handed a server-generated private key. The reply (200,
// application/json; charset=utf-8, Cache-Control: no-store) is
//
//	{"format":"lazywolf-claim/1",
//	 "device":{"id":"dev_…","name":"…"},
//	 "public_key":"<the key sent, echoed>",
//	 "address":"10.66.66.5/32", "dns":["10.66.66.1"], "mtu":1412,
//	 "server_public_key":"…", "preshared_key":"…",
//	 "allowed_ips":["10.66.66.1/32","10.66.67.0/24"],
//	 "endpoints":["<host the client reached>:<listen port>","<settings.endpoint>"],
//	 "persistent_keepalive":25,
//	 "catalog_version":1,
//	 "api_prefix":"/lazywolf"}
//
// The optional api_prefix is the well-known public console mount
// ("/lazywolf") when the claim arrived through a published front-door
// port that is not the console listen port. It is omitted for a direct
// client of the listen port, which keeps using /api/ at the origin root.
// It is a path prefix only; it never includes a host, and /claim/ stays
// at the site root.
//
// The values are those of the .conf the browser download would hold
// (clientconf.FromDelivery), minus the private key. There is no
// private_key field. endpoints lists the LAN endpoint first (the host
// name or IPv4 address of the request's Host with the WireGuard listen
// port; skipped for IPv6) and then the advertised endpoint (deduplicated).
//
// Errors are JSON {"error","message"}. The checks run in this order:
//
//  1. Before the token is looked up, so the answer is the same for any
//     token and says nothing about it: 400 bad_request (markers
//     inconsistent), 400 invalid_public_key when public_key is not a
//     canonical base64 32-byte key (keys.ParsePublicKey, a format check
//     only), and 503 restart_pending when settings wait for a restart.
//  2. In the store mutation that consumes the claim: first the claim's
//     own status, 404 claim_invalid (unknown, expired, used, revoked),
//     which counts toward the lockout as before; then the key against the
//     state, 400 invalid_public_key when it is all-zero, the server's key
//     or already used by a device (store.ErrBadPublicKey). The mutation
//     rolls back, so a refused key never consumes the claim.
//
// No 400 or 503 counts as a bad token (the request rate limit still
// applies) and each leaves the link unused. Other store failures are 503
// unavailable. Only the format check answers without a valid link;
// whether a key is already in use can be learned only with one.
//
// The claim page (GET/HEAD of an open link) advertises this mode with
// X-LazyWolf-Claim: client-key/1, so the client can find out without
// using the link whether the console is new enough.

const (
	claimModeHeader    = "X-LazyWolf-Claim"
	claimModeClientKey = "client-key/1"
	claimReplyFormat   = "lazywolf-claim/1"
)

// acceptsJSON reports whether an Accept header lists application/json.
func acceptsJSON(accept string) bool {
	for _, part := range strings.Split(accept, ",") {
		if mt, _, err := mime.ParseMediaType(strings.TrimSpace(part)); err == nil && mt == "application/json" {
			return true
		}
	}
	return false
}

// clientKeyRequested reports whether a parsed claim form selects the
// client-key mode.
func clientKeyRequested(r *http.Request) bool {
	_, hasKey := r.PostForm["public_key"]
	return hasKey || acceptsJSON(r.Header.Get("Accept"))
}

type claimReplyDevice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// claimReply is the JSON reply without the preshared key, which is
// appended to a wiped buffer.
type claimReply struct {
	Format              string           `json:"format"`
	Device              claimReplyDevice `json:"device"`
	PublicKey           string           `json:"public_key"`
	Address             string           `json:"address"`
	DNS                 []string         `json:"dns"`
	MTU                 int              `json:"mtu"`
	ServerPublicKey     string           `json:"server_public_key"`
	AllowedIPs          []string         `json:"allowed_ips"`
	Endpoints           []string         `json:"endpoints"`
	PersistentKeepalive int              `json:"persistent_keepalive"`
	CatalogVersion      int              `json:"catalog_version,omitempty"`
	APIPrefix           string           `json:"api_prefix,omitempty"`
	Relay               *claimRelay      `json:"relay,omitempty"`
	// Path is the connect path for this invite: "direct" or "relay-tls".
	// Chosen on the console (connect_path); not a client-side fallback.
	Path string `json:"path,omitempty"`
}

// claimRelay is the optional relay object in a claim reply (schema for M2+).
type claimRelay struct {
	URL        string `json:"url"`
	SPKISHA256 string `json:"spki_sha256"`
	Secret     string `json:"secret"` // 64 hex; write-once in the claim reply
}

// claimReplyEndpoints is the LAN endpoint (the host the client reached,
// with the WireGuard listen port) and then the advertised one.
func claimReplyEndpoints(reqHost string, set store.Settings) []string {
	out := []string{}
	host := reqHost
	if h, _, err := net.SplitHostPort(reqHost); err == nil {
		host = h
	}
	if a, err := netip.ParseAddr(host); host != "" && set.ListenPort != 0 && (err != nil || a.Is4()) {
		out = append(out, net.JoinHostPort(host, strconv.Itoa(int(set.ListenPort))))
	}
	if set.Endpoint != "" && (len(out) == 0 || !strings.EqualFold(out[0], set.Endpoint)) {
		out = append(out, set.Endpoint)
	}
	return out
}

// claimPostClientKey answers a client-key claim (see the top of this
// file). The form is already parsed and confirm=1 checked.
func (s *Server) claimPostClientKey(w http.ResponseWriter, r *http.Request, tok, ip string, now time.Time, external *ExternalEntry) {
	vals, hasKey := r.PostForm["public_key"]
	if !hasKey || len(vals) != 1 || !acceptsJSON(r.Header.Get("Accept")) {
		s.cfg.Logf("console: claim link POST from %s refused: a client-key claim needs one public_key field and Accept: application/json", ip)
		writeErr(w, http.StatusBadRequest, "bad_request", "a client-key claim sends exactly one public_key form field with Accept: application/json; the link is still unused")
		return
	}
	pub, err := keys.ParsePublicKey(vals[0])
	if err != nil {
		s.cfg.Logf("console: claim link POST from %s refused: malformed public key; the link stays unused", ip)
		writeErr(w, http.StatusBadRequest, "invalid_public_key", "public_key is not a canonical base64 32-byte WireGuard public key; the link is still unused")
		return
	}
	if p := s.settingsView().PendingRestart; len(p) > 0 {
		s.cfg.Logf("console: claim link POST from %s refused: settings %v wait for a restart", ip, p)
		writeErr(w, http.StatusServiceUnavailable, "restart_pending", "server settings wait for a restart: ask the admin; the link is still unused")
		return
	}
	var dl store.Delivery
	var relaySecret []byte
	hash := claimTokenHash(tok, external)
	if external != nil {
		dl, relaySecret, err = s.st.ConsumeRelayClaim(hash, pub.String(), ip)
		defer clear(relaySecret)
	} else {
		dl, err = s.st.ConsumeLinkClaim(hash, pub.String(), ip)
	}
	if err != nil {
		auditStoreError(r, err, "", "", "")
		if s.claimQuarantined(w, err, true) {
			return
		}
		var uncertain *store.StateWriteUncertainError
		if errors.As(err, &uncertain) {
			writeErr(w, http.StatusInternalServerError, "claim_uncertain", "claim outcome is uncertain; do not retry; ask the administrator to stop the service and inspect its data")
			return
		}
		var committed *store.CommittedError
		if errors.As(err, &committed) {
			s.cfg.Logf("console: claim link POST from %s failed after state commit: %v", ip, err)
			// Existing clients classify POST 500 as uncertain and do not retry.
			writeErr(w, http.StatusInternalServerError, "claim_uncertain", "the claim was used but the configuration was not delivered; ask the admin to revoke the device")
			return
		}
		switch {
		case errors.Is(err, store.ErrClaimUnknown), errors.Is(err, store.ErrClaimExpired),
			errors.Is(err, store.ErrClaimUsed), errors.Is(err, store.ErrClaimRevoked):
			s.claimLim.fail(ip, now)
			s.cfg.Logf("console: claim link POST from %s refused: %v", ip, err)
			writeErr(w, http.StatusNotFound, "claim_invalid", "the link is invalid, expired or already used: ask the admin for a new one")
		case errors.Is(err, store.ErrPurposeMode):
			writeErr(w, http.StatusServiceUnavailable, "purpose_mode", msgOfficePaused)
		case errors.Is(err, store.ErrBadPublicKey):
			s.cfg.Logf("console: claim link POST from %s refused: %v; the link stays unused", ip, err)
			writeErr(w, http.StatusBadRequest, "invalid_public_key", err.Error()+"; the link is still unused")
		default:
			s.cfg.Logf("console: claim link POST from %s failed: %v", ip, err)
			writeErr(w, http.StatusServiceUnavailable, "unavailable", "the server cannot issue a config right now: ask the admin")
		}
		return
	}
	auditCommitted(r, dl.Device.ID, "", dl.Claim.ID)
	defer dl.PSK.Zero()
	var none keys.PrivateKey // never set: the client holds the private key
	c := clientconf.FromDelivery(&none, &dl)
	defer c.Zero()
	rep := claimReply{
		Format:              claimReplyFormat,
		Device:              claimReplyDevice{ID: dl.Device.ID, Name: dl.Device.Name},
		PublicKey:           pub.String(),
		Address:             c.Address.String(),
		DNS:                 []string{c.DNS.String()},
		MTU:                 c.MTU,
		ServerPublicKey:     c.PeerPublicKey.String(),
		PersistentKeepalive: c.PersistentKeepalive,
		CatalogVersion:      devicecatalog.Version,
		APIPrefix:           claimAPIPrefix(r, s.cfg.Hosts),
	}
	for _, p := range c.AllowedIPs {
		rep.AllowedIPs = append(rep.AllowedIPs, p.String())
	}
	if external != nil {
		// List the TCP relay first. Existing clients use a leading UDP
		// candidate to synthesize a second one at the invitation's host,
		// but this host does not listen for WireGuard UDP.
		address := external.Address
		rep.Relay = &claimRelay{URL: address, SPKISHA256: s.cfg.TLSInfo.SPKISHA256, Secret: hex.EncodeToString(relaySecret)}
		rep.Endpoints = []string{"relay://" + address}
		if ep := dl.Settings.Endpoint; ep != "" && endpoint.Check(ep) == nil {
			if _, marker := endpoint.StripRelayScheme(ep); !marker {
				rep.Endpoints = append(rep.Endpoints, ep)
			}
		}
	} else {
		rep.Relay = s.claimRelayObject()
		rep.Endpoints = s.appendRelayEndpoint(claimReplyEndpoints(r.Host, dl.Settings))
	}
	rep.Path = "direct"
	if store.NormConnectPath(dl.Settings.ConnectPath) == store.ConnectPathEnhanced && rep.Relay != nil {
		rep.Path = "relay-tls"
	}
	head, err := json.Marshal(rep)
	if err != nil { // unreachable: plain strings and ints
		s.cfg.Logf("console: claim link POST from %s failed after delivery: %v", ip, err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not encode the reply")
		return
	}
	buf := make([]byte, 0, len(head)+80)
	defer func() { clear(buf[:cap(buf)]) }()
	buf = append(buf, head[:len(head)-1]...)
	buf = append(buf, `,"preshared_key":"`...)
	buf = c.PresharedKey.AppendBase64(buf)
	buf = append(buf, "\"}\n"...)
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(buf)))
	s.writeClaimResponse(w, buf, "link, key pair generated by the client", dl.Claim.ID, ip)
}

// claimAPIPrefix advertises the well-known public API mount when this
// claim was received on a published front-door port, not on the console
// listen port. X-Forwarded-Port is trusted only from a loopback peer,
// same as requestHTTPS. No host name is stored or compared.
func claimAPIPrefix(r *http.Request, hosts []string) string {
	return devicecatalog.AdvertisedAPIPrefix(clientFacingPort(r), consoleListenPort(hosts))
}

func consoleListenPort(hosts []string) uint16 {
	var port uint16
	for _, h := range hosts {
		host, p, err := net.SplitHostPort(h)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if !((ip != nil && ip.IsLoopback()) || strings.EqualFold(host, "localhost")) {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		u := uint16(n)
		if port == 0 {
			port = u
			continue
		}
		if port != u {
			return 0
		}
	}
	return port
}

func clientFacingPort(r *http.Request) uint16 {
	if remoteIsLoopback(r.RemoteAddr) {
		if p := parseTCPPort(r.Header.Get("X-Forwarded-Port")); p != 0 {
			return p
		}
	}
	if _, p, err := net.SplitHostPort(r.Host); err == nil {
		if n := parseTCPPort(p); n != 0 {
			return n
		}
	}
	if requestHTTPS(r) {
		return 443
	}
	return 80
}

func parseTCPPort(s string) uint16 {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return uint16(n)
}

func (s *Server) claimRelayObject() *claimRelay {
	set := s.st.Settings()
	mode := set.RelayMode
	if mode == "" || mode == "off" {
		return nil
	}
	secret, err := s.st.RelaySecret()
	if err != nil {
		return nil
	}
	defer clear(secret)
	url := set.RelayURL
	spki := set.RelaySPKISHA256
	if mode == "embedded" {
		url = s.embeddedRelayDial(set)
		if url == "" {
			return nil
		}
		// Prefer the live embedded cert pin when present under data/relay-tls.
		if pin := s.embeddedRelayPin(); pin != "" {
			spki = pin
		}
	}
	if url == "" || spki == "" {
		return nil
	}
	return &claimRelay{URL: url, SPKISHA256: spki, Secret: hex.EncodeToString(secret)}
}

func (s *Server) appendRelayEndpoint(eps []string) []string {
	set := s.st.Settings()
	mode := set.RelayMode
	if mode == "" || mode == "off" {
		return eps
	}
	hostport := ""
	if mode == "embedded" {
		hostport = s.embeddedRelayDial(set)
	} else if set.RelayURL != "" {
		hostport = strings.TrimPrefix(strings.TrimPrefix(set.RelayURL, "relay://"), "relay-tls://")
	}
	if hostport == "" {
		return eps
	}
	ep := "relay://" + hostport
	for _, e := range eps {
		if strings.EqualFold(e, ep) {
			return eps
		}
	}
	return append(eps, ep)
}

func (s *Server) embeddedRelayPin() string {
	// Best-effort: read <data>/relay-tls cert pin without mutating.
	dir := filepath.Join(s.st.Dir(), "relay-tls")
	info := tlscert.Inspect(dir)
	if info.Err != nil || info.Pin.IsZero() {
		return ""
	}
	return info.Pin.String()
}

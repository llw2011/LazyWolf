package console

import (
	"encoding/json"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/clientconf"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/store"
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
//	 "persistent_keepalive":25}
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
func (s *Server) claimPostClientKey(w http.ResponseWriter, r *http.Request, tok, ip string, now time.Time) {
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
	dl, err := s.st.ConsumeLinkClaim(store.HashClaimToken(tok), pub.String(), ip)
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
		Endpoints:           claimReplyEndpoints(r.Host, dl.Settings),
		PersistentKeepalive: c.PersistentKeepalive,
		CatalogVersion:      devicecatalog.Version,
	}
	for _, p := range c.AllowedIPs {
		rep.AllowedIPs = append(rep.AllowedIPs, p.String())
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

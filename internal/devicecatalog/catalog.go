// Package devicecatalog defines the device service catalog and purpose requests. It has no
// persistence: a purpose-bound credential is derived from the already sealed
// device PSK. It is never a WireGuard key or an administrator credential.
package devicecatalog

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/keys"
)

const (
	Version      = 1
	Path         = "/api/device/services"
	StreamPath   = "/api/device/services/stream"
	PunchPath    = "/api/device/punch-endpoints"
	Format       = "lazywolf-services/1"
	MaxServices  = 256
	MaxReplySize = 256 << 10
	DeviceHeader = "X-LazyWolf-Device"
	// Opt in explicitly. Old clients reject unknown fields, and must
	// never receive a legacy, unrestricted list of device peers.
	BrowserHeader      = "X-LazyWolf-Browser"
	AppPolicyHeader    = "X-LazyWolf-App-Policy"
	ServiceCheckHeader = "X-LazyWolf-Service-Checks"
	keyInfo            = "lazywolf/device-catalog/v1\x00"
)

var (
	ErrUnsupported = errors.New("device catalog: unavailable for this connection")
	ErrAuth        = errors.New("device catalog: device authorization refused")
	ErrUnavailable = errors.New("device catalog: server unavailable")
	ErrReply       = errors.New("device catalog: invalid response")
	ErrThrottled   = errors.New("device catalog: try again later")
)

// Service deliberately excludes target hosts, target ports and credentials.
type Service struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"` // optional summary chosen by the administrator
	VirtualIP   string `json:"virtual_ip"`
	Port        int    `json:"port"`
	Proto       string `json:"proto"`
	Browser     bool   `json:"browser,omitempty"`
	Dashboard   bool   `json:"dashboard,omitempty"` // always a browser, never a forwarded port
}

// Peer is another active device visible in enhanced mode.
// PublicKey is the peer WireGuard public key (canonical base64).
// Endpoint is the preferred punchable UDP address (ip:port); empty when
// none is known. Endpoints lists additional candidates (LAN first when the
// viewer shares a subnet, then other reported locals, then the server-
// observed public mapping). Loopback must never be advertised. Clients try
// candidates for a direct handshake; otherwise traffic stays on the hub,
// including over the self-built TLS relay when UDP to the server is blocked.
type Peer struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	TunnelIP  string   `json:"tunnel_ip"`
	PublicKey string   `json:"public_key,omitempty"`
	Endpoint  string   `json:"endpoint,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
}

// AppRoute is relative to the receiving device. Outbound entries refer
// to one of its granted services. Inbound entries authorize just that
// peer and port. A hub-only publication never includes the viewer.
type AppRoute struct {
	ServiceID  string `json:"service_id"`
	PeerID     string `json:"peer_id"`
	Port       uint16 `json:"port"`
	Inbound    bool   `json:"inbound,omitempty"`
	Generation uint64 `json:"generation"` // Changes when this direct grant is interrupted.
}

type Reply struct {
	Purpose     string     `json:"purpose,omitempty"`
	Format      string     `json:"format"`
	Services    []Service  `json:"services"`
	ConnectPath string     `json:"connect_path,omitempty"` // direct | enhanced; empty = direct
	DeviceCIDR  string     `json:"device_cidr,omitempty"`  // set when enhanced
	Peers       []Peer     `json:"peers,omitempty"`        // other devices when enhanced
	Revision    uint64     `json:"revision,omitempty"`     // catalog event revision for stream catch-up
	Routes      []AppRoute `json:"app_routes,omitempty"`
	Published   []uint16   `json:"published_tcp,omitempty"` // hub proxy to this host
}

func validID(id, prefix string) bool {
	if len(id) != len(prefix)+16 || !strings.HasPrefix(id, prefix) {
		return false
	}
	for _, c := range id[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func ValidDeviceID(id string) bool { return validID(id, "dev_") }

// DeriveToken uses RFC 5869 HKDF-SHA256: IKM=PSK, salt=server public key,
// info=versioned purpose + NUL + the canonical device ID, output=32 bytes.
// The returned bearer grants only device catalog and signed update reads. The caller wipes it after use.
func DeriveToken(psk keys.PresharedKey, server keys.PublicKey, deviceID string) ([32]byte, error) {
	defer psk.Zero()
	return deriveBearer(psk, server, deviceID, keyInfo)
}

func deriveBearer(psk keys.PresharedKey, server keys.PublicKey, deviceID, info string) ([32]byte, error) {
	defer psk.Zero()
	var token [32]byte
	if psk.IsZero() || server.IsZero() || !ValidDeviceID(deviceID) {
		return token, ErrAuth
	}
	b, err := hkdf.Key(sha256.New, psk[:], server[:], info+deviceID, len(token))
	if err != nil {
		return token, ErrAuth
	}
	copy(token[:], b)
	clear(b)
	return token, nil
}

// ValidateOrigin accepts only an explicit HTTPS origin, never a path, query,
// userinfo or alternate URL spelling that could redirect a credential.
func ValidateOrigin(origin string) error {
	if len(origin) > 320 {
		return ErrUnsupported
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" || u.Host == "" || claimuri.CheckURLHost(u) != nil {
		return ErrUnsupported
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || u.Port() != strconv.Itoa(port) || origin != "https://"+u.Host {
		return ErrUnsupported
	}
	return nil
}

// validServiceDescription accepts the optional short summary from the server.
func validServiceDescription(description string) bool {
	return description == "" ||
		utf8.ValidString(description) && description == strings.TrimSpace(description) &&
			utf8.RuneCountInString(description) <= 120 && !strings.ContainsFunc(description, unicode.IsControl)
}

// Validate checks the whole response before any row can reach a UI.
func (r Reply) Validate() error { return r.validateFor(true) }

// A client that did not opt in must never mistake a window for raw HTTP.
func (r Reply) validateFor(browsers bool) error {
	if r.Purpose != "" && !validPurpose(r.Purpose) || r.Purpose == PurposeHome && len(r.Peers)+len(r.Routes)+len(r.Published) != 0 {
		return ErrReply
	}
	if r.Format != Format || r.Services == nil || len(r.Services) > MaxServices {
		return ErrReply
	}
	ids, addresses := map[string]bool{}, map[string]bool{}
	for _, s := range r.Services {
		ip, err := netip.ParseAddr(s.VirtualIP)
		if s.Dashboard && !s.Browser || s.Browser && (!browsers || s.Proto != "tcp" || s.Port != 80) ||
			!validID(s.ID, "svc_") || ids[s.ID] || err != nil || !ip.Is4() ||
			!netip.MustParsePrefix("10.66.67.0/24").Contains(ip) || ip.As4()[3] == 0 || ip.As4()[3] == 255 ||
			s.VirtualIP != ip.String() || s.Port < 1 || s.Port > 65535 || (s.Proto != "tcp" && s.Proto != "udp") ||
			!utf8.ValidString(s.Name) || s.Name == "" || s.Name != strings.TrimSpace(s.Name) || utf8.RuneCountInString(s.Name) > 64 ||
			strings.ContainsFunc(s.Name, unicode.IsControl) || claimuri.LooksLikeClaim(s.Name) ||
			!validServiceDescription(s.Description) {
			return ErrReply
		}
		tuple := s.Proto + "/" + s.VirtualIP + ":" + strconv.Itoa(s.Port)
		if addresses[tuple] {
			return ErrReply
		}
		ids[s.ID], addresses[tuple] = true, true
	}
	switch strings.TrimSpace(r.ConnectPath) {
	case "", "direct", "enhanced":
	default:
		return ErrReply
	}
	path := strings.TrimSpace(r.ConnectPath)
	if path == "" {
		path = "direct"
	}
	if cidr := strings.TrimSpace(r.DeviceCIDR); cidr != "" {
		pref, err := netip.ParsePrefix(cidr)
		if err != nil || !pref.IsValid() || !pref.Addr().Is4() || pref != pref.Masked() || cidr != pref.String() {
			return ErrReply
		}
	}
	seenPeer := map[string]bool{}
	peerIPs := map[netip.Addr]bool{}
	for _, peer := range r.Peers {
		ip, err := netip.ParseAddr(peer.TunnelIP)
		if !ValidDeviceID(peer.ID) || seenPeer[peer.ID] || err != nil || !ip.Is4() ||
			peer.TunnelIP != ip.String() || !utf8.ValidString(peer.Name) || peer.Name == "" ||
			peer.Name != strings.TrimSpace(peer.Name) || utf8.RuneCountInString(peer.Name) > 64 ||
			strings.ContainsFunc(peer.Name, unicode.IsControl) {
			return ErrReply
		}
		if pk := strings.TrimSpace(peer.PublicKey); pk != "" {
			if _, err := keys.ParsePublicKey(pk); err != nil {
				return ErrReply
			}
		}
		checkEP := func(ep string) error {
			ep = strings.TrimSpace(ep)
			if ep == "" {
				return nil
			}
			ap, err := netip.ParseAddrPort(ep)
			if err != nil || !Punchable(ap) || ep != netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String() {
				return ErrReply
			}
			return nil
		}
		if err := checkEP(peer.Endpoint); err != nil {
			return err
		}
		if len(peer.Endpoints) > MaxPunchEndpoints {
			return ErrReply
		}
		seenEP := map[string]bool{}
		for _, ep := range peer.Endpoints {
			ep = strings.TrimSpace(ep)
			if ep == "" || seenEP[ep] {
				return ErrReply
			}
			if err := checkEP(ep); err != nil {
				return err
			}
			seenEP[ep] = true
		}
		if peerIPs[ip] {
			return ErrReply
		}
		peerIPs[ip], seenPeer[peer.ID] = true, true
	}
	if path != "enhanced" && (len(r.Peers) > 0 || strings.TrimSpace(r.DeviceCIDR) != "" || len(r.Routes)+len(r.Published) > 0) {
		return ErrReply
	}
	if len(r.Routes)+len(r.Published) > 0 {
		prefix, err := netip.ParsePrefix(r.DeviceCIDR)
		if err != nil || !prefix.Addr().IsPrivate() || prefix.Bits() < 8 || prefix.Bits() > 30 || prefix.Overlaps(netip.MustParsePrefix("10.66.67.0/24")) {
			return ErrReply
		}
		for _, p := range r.Peers {
			ip, _ := netip.ParseAddr(p.TunnelIP)
			pub, err := keys.ParsePublicKey(p.PublicKey)
			if err != nil || pub.IsZero() || !prefix.Contains(ip) || ip == prefix.Addr() || ip == prefix.Addr().Next() || !prefix.Contains(ip.Next()) {
				return ErrReply
			}
		}
		published := map[uint16]bool{}
		for _, port := range r.Published {
			if port == 0 || published[port] {
				return ErrReply
			}
			published[port] = true
		}
		outbound := map[string]bool{}
		windows := map[string]bool{}
		for _, sv := range r.Services {
			if sv.Browser {
				windows[sv.ID] = true
			} else if sv.Proto == "tcp" {
				outbound[sv.ID] = true
			}
		}
		for _, route := range r.Routes {
			if windows[route.ServiceID] || route.Port == 0 || route.Generation == 0 || !validID(route.ServiceID, "svc_") || !seenPeer[route.PeerID] {
				return ErrReply
			}
			if route.Inbound {
				if !published[route.Port] {
					return ErrReply
				}
			} else {
				if !outbound[route.ServiceID] {
					return ErrReply
				}
				delete(outbound, route.ServiceID)
			}
		}
	}
	return nil
}

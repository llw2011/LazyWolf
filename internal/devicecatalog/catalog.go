// Package devicecatalog defines the read-only device service catalog. It has no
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
	Format       = "lazywolf-services/1"
	MaxServices  = 256
	MaxReplySize = 256 << 10
	DeviceHeader = "X-LazyWolf-Device"
	keyInfo      = "lazywolf/device-catalog/v1\x00"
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
	ID        string `json:"id"`
	Name      string `json:"name"`
	VirtualIP string `json:"virtual_ip"`
	Port      int    `json:"port"`
	Proto     string `json:"proto"`
}

type Reply struct {
	Format   string    `json:"format"`
	Services []Service `json:"services"`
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
// The returned bearer grants only catalog reads. The caller wipes it after use.
func DeriveToken(psk keys.PresharedKey, server keys.PublicKey, deviceID string) ([32]byte, error) {
	defer psk.Zero()
	var token [32]byte
	if psk.IsZero() || server.IsZero() || !ValidDeviceID(deviceID) {
		return token, ErrAuth
	}
	b, err := hkdf.Key(sha256.New, psk[:], server[:], keyInfo+deviceID, len(token))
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

// Validate checks the whole response before any row can reach a UI.
func (r Reply) Validate() error {
	if r.Format != Format || r.Services == nil || len(r.Services) > MaxServices {
		return ErrReply
	}
	ids, addresses := map[string]bool{}, map[string]bool{}
	for _, s := range r.Services {
		ip, err := netip.ParseAddr(s.VirtualIP)
		if !validID(s.ID, "svc_") || ids[s.ID] || err != nil || !ip.Is4() ||
			!netip.MustParsePrefix("10.66.67.0/24").Contains(ip) || ip.As4()[3] == 0 || ip.As4()[3] == 255 ||
			s.VirtualIP != ip.String() || s.Port < 1 || s.Port > 65535 || (s.Proto != "tcp" && s.Proto != "udp") ||
			!utf8.ValidString(s.Name) || s.Name == "" || s.Name != strings.TrimSpace(s.Name) || utf8.RuneCountInString(s.Name) > 64 ||
			strings.ContainsFunc(s.Name, unicode.IsControl) || claimuri.LooksLikeClaim(s.Name) {
			return ErrReply
		}
		tuple := s.Proto + "/" + s.VirtualIP + ":" + strconv.Itoa(s.Port)
		if addresses[tuple] {
			return ErrReply
		}
		ids[s.ID], addresses[tuple] = true, true
	}
	return nil
}

// Package profilecheck contains the shared, non-secret profile validation
// rules for the Windows client and the Android binding. Validation performs
// no I/O and has no platform, storage or tunnel dependencies.
package profilecheck

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/endpoint"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

const (
	SchemaVersion = 1
	MaxNameLen    = 32
	MaxEndpoints  = 8
)

// Schema rejects unknown versions rather than treating them as this version.
func Schema(version int) error {
	if version != SchemaVersion {
		return fmt.Errorf("unsupported schema %d (this version reads %d)", version, SchemaVersion)
	}
	return nil
}

// Name checks the common profile identifier syntax. Windows additionally
// reserves device filenames; Android intentionally continues to accept them.
// Error text never includes the supplied name, including pasted claim tokens.
func Name(name string, windows bool) error {
	if claimuri.LooksLikeClaim(name) {
		return fmt.Errorf("name: %s", claimuri.NotA("a profile name"))
	}
	bad := fmt.Errorf("name must be 1-%d characters of a-z 0-9 _ - starting with a letter or digit", MaxNameLen)
	if name == "" || len(name) > MaxNameLen || name[0] == '-' || name[0] == '_' {
		return bad
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return bad
		}
	}
	if windows {
		switch name {
		case "con", "prn", "aux", "nul":
			return bad
		}
		if len(name) == 4 && (strings.HasPrefix(name, "com") || strings.HasPrefix(name, "lpt")) && name[3] >= '0' && name[3] <= '9' {
			return bad
		}
	}
	return nil
}

// Fields is a view of a profile's common connection fields. It contains no
// private key or PSK. Validate neither changes nor retains the supplied slices.
// Platform-specific metadata (forwards, device identity and catalog capability)
// remains with the caller, which must validate it separately.
type Fields struct {
	Address             netip.Prefix
	DNS                 []netip.Addr
	MTU                 int
	ServerPublicKey     keys.PublicKey
	AllowedIPs          []netip.Prefix
	PersistentKeepalive int
	Endpoints           []string
	Resolver            string
	ConsoleSPKISHA256   string
}

// Validate applies the common connection rules. Android requires a nonempty
// endpoint list; Windows allows an imported profile to acquire endpoints later.
// An empty Resolver selects the system resolver. DNS and Resolver are distinct:
// DNS is profile data, while Resolver resolves endpoint names before tunneling.
func Validate(p Fields, requireEndpoint bool) error {
	if !p.Address.IsValid() || !p.Address.Addr().Is4() || p.Address.Bits() != 32 {
		return errors.New("address must be an IPv4 /32")
	}
	for _, d := range p.DNS {
		if !d.Is4() {
			return errors.New("dns must be IPv4")
		}
	}
	if p.MTU < 1280 || p.MTU > 1500 {
		return errors.New("mtu must be 1280-1500")
	}
	if p.ServerPublicKey.IsZero() {
		return errors.New("server public key missing")
	}
	if len(p.AllowedIPs) == 0 {
		return errors.New("allowed_ips empty")
	}
	for _, a := range p.AllowedIPs {
		if !a.IsValid() || !a.Addr().Is4() || a != a.Masked() {
			return errors.New("allowed_ips must be masked IPv4 prefixes")
		}
	}
	if p.PersistentKeepalive < 0 || p.PersistentKeepalive > 65535 {
		return errors.New("persistent_keepalive must be 0-65535")
	}
	if requireEndpoint && len(p.Endpoints) == 0 {
		return errors.New("no endpoint")
	}
	if len(p.Endpoints) > MaxEndpoints {
		return fmt.Errorf("more than %d endpoints", MaxEndpoints)
	}
	for i, e := range p.Endpoints {
		if err := endpoint.Check(e); err != nil {
			return fmt.Errorf("endpoint %d invalid: %v", i+1, err)
		}
		if slices.ContainsFunc(p.Endpoints[:i], func(o string) bool { return strings.EqualFold(o, e) }) {
			return errors.New("duplicate endpoint")
		}
	}
	if p.Resolver != "" {
		if ap, err := netip.ParseAddrPort(p.Resolver); err != nil || !ap.Addr().Is4() || ap.Port() == 0 {
			return errors.New("resolver must be an IPv4 address:port")
		}
	}
	if p.ConsoleSPKISHA256 != "" {
		pin, err := tlspin.Parse(p.ConsoleSPKISHA256)
		if err != nil || pin.IsZero() || pin.String() != p.ConsoleSPKISHA256 {
			return errors.New("console_spki_sha256 must be 64 lowercase hex characters, not all zero")
		}
	}
	return nil
}

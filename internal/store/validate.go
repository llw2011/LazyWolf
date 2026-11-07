package store

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"lazywolf/internal/endpoint"
	"lazywolf/internal/keys"
)

const maxNameLen = 64

// maxTombstoneName bounds a deleted device's name (bytes); see validate.
const maxTombstoneName = 1024

// reserved reports whether a is unusable for allocation in p: the network
// address, the server's .1 address, or the broadcast address.
func reserved(p netip.Prefix, a netip.Addr) bool {
	return a == p.Addr() || a == p.Addr().Next() || !p.Contains(a.Next())
}

// ServerIP returns the server's own address in p (the first host, .1).
func ServerIP(p netip.Prefix) netip.Addr { return p.Masked().Addr().Next() }

// allocate returns the lowest free host address in p, skipping reserved ones.
func allocate(p netip.Prefix, used map[netip.Addr]bool) (netip.Addr, error) {
	p = p.Masked()
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		if !reserved(p, a) && !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: no free address left in %s", ErrInvalid, p)
}

func validateName(kind, name string) error {
	if name != strings.TrimSpace(name) || name == "" {
		return fmt.Errorf("%w: %s name must be non-empty without leading/trailing spaces", ErrInvalid, kind)
	}
	if utf8.RuneCountInString(name) > maxNameLen {
		return fmt.Errorf("%w: %s name longer than %d characters", ErrInvalid, kind, maxNameLen)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s name contains control characters", ErrInvalid, kind)
		}
	}
	return nil
}

// validKey reports whether k is a WireGuard key (base64 of 32 bytes) in
// its canonical spelling, so that the string comparisons in validate
// (uniqueness, "not the server key") compare key bytes.
// Error messages never include the key itself.
func validKey(k string) bool {
	p, err := keys.ParsePublicKey(k)
	return err == nil && k == p.String()
}

func validatePrefix(what string, p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is4() {
		return fmt.Errorf("%w: %s must be an IPv4 CIDR", ErrInvalid, what)
	}
	if p != p.Masked() {
		return fmt.Errorf("%w: %s %s has host bits set (use %s)", ErrInvalid, what, p, p.Masked())
	}
	if p.Bits() < 16 || p.Bits() > 30 {
		return fmt.Errorf("%w: %s %s must be between /16 and /30", ErrInvalid, what, p)
	}
	return nil
}

func (set Settings) validate() error {
	if set.ListenPort == 0 {
		return fmt.Errorf("%w: listen port must be 1-65535", ErrInvalid)
	}
	if set.MTU < 1280 || set.MTU > 1500 {
		return fmt.Errorf("%w: MTU %d out of range 1280-1500", ErrInvalid, set.MTU)
	}
	if err := validatePrefix("device CIDR", set.DeviceCIDR); err != nil {
		return err
	}
	if err := validatePrefix("service CIDR", set.ServiceCIDR); err != nil {
		return err
	}
	if set.DeviceCIDR.Overlaps(set.ServiceCIDR) {
		return fmt.Errorf("%w: device CIDR %s and service CIDR %s overlap", ErrInvalid, set.DeviceCIDR, set.ServiceCIDR)
	}
	if set.Endpoint != "" {
		if err := ValidateEndpoint(set.Endpoint); err != nil {
			return err
		}
	}
	if set.ClaimTTLMinutes < 1 || set.ClaimTTLMinutes > MaxClaimTTLMinutes {
		return fmt.Errorf("%w: claim TTL %d minutes out of range 1-%d", ErrInvalid, set.ClaimTTLMinutes, MaxClaimTTLMinutes)
	}
	return nil
}

// validate checks the whole state: settings, field validity, uniqueness,
// address ranges and referential integrity. It is run after every mutation
// and on load.
func (st *State) validate() error {
	if err := st.Settings.validate(); err != nil {
		return err
	}
	if !validKey(st.ServerPublicKey) {
		return fmt.Errorf("%w: server public key is missing or not a WireGuard key", ErrInvalid)
	}
	dc, sc := st.Settings.DeviceCIDR, st.Settings.ServiceCIDR

	ids := map[string]bool{}
	devNames := map[string]bool{}
	devIPs := map[netip.Addr]bool{}
	pubKeys := map[string]bool{}
	for _, d := range st.Devices {
		if d.ID == "" || ids[d.ID] {
			return fmt.Errorf("%w: duplicate or empty device id %q", ErrInvalid, d.ID)
		}
		ids[d.ID] = true
		if err := validateName("device", d.Name); err != nil {
			return err
		}
		// Names must be unique among non-revoked devices only, so a lost
		// device can be revoked and its replacement reuse the name. Revoked
		// tunnel IPs and public keys are still never reused (checked below).
		if d.Status != StatusRevoked {
			key := strings.ToLower(d.Name)
			if devNames[key] {
				return fmt.Errorf("%w: device name %q already used", ErrInvalid, d.Name)
			}
			devNames[key] = true
		}
		a := d.TunnelIP.Addr()
		if d.TunnelIP.Bits() != 32 || !dc.Contains(a) || reserved(dc, a) {
			return fmt.Errorf("%w: device %q tunnel IP %s is not a usable /32 in %s", ErrInvalid, d.Name, d.TunnelIP, dc)
		}
		if devIPs[a] {
			return fmt.Errorf("%w: tunnel IP %s used twice", ErrInvalid, a)
		}
		devIPs[a] = true
		switch d.Status {
		case StatusPending:
			if d.PublicKey != "" {
				return fmt.Errorf("%w: pending device %q must not have a public key yet", ErrInvalid, d.Name)
			}
		case StatusActive:
			if !validKey(d.PublicKey) {
				return fmt.Errorf("%w: device %q public key is not a WireGuard key", ErrInvalid, d.Name)
			}
		case StatusRevoked:
			if d.RevokedAt == nil {
				return fmt.Errorf("%w: revoked device %q has no revoked_at", ErrInvalid, d.Name)
			}
		default:
			return fmt.Errorf("%w: device %q has unknown status %q", ErrInvalid, d.Name, d.Status)
		}
		if d.Status != StatusRevoked && d.RevokedAt != nil {
			return fmt.Errorf("%w: device %q has revoked_at but is %s", ErrInvalid, d.Name, d.Status)
		}
		if d.PublicKey != "" {
			if d.PublicKey == st.ServerPublicKey {
				return fmt.Errorf("%w: device %q uses the server's public key", ErrInvalid, d.Name)
			}
			if pubKeys[d.PublicKey] {
				return fmt.Errorf("%w: device %q reuses another device's public key", ErrInvalid, d.Name)
			}
			pubKeys[d.PublicKey] = true
		}
	}
	// Tombstones keep their IP and key retired: neither may appear on a
	// device or another tombstone. The IP need not be inside the current
	// device CIDR (only live records constrain a CIDR change).
	for _, t := range st.DeletedDevices {
		if t.ID == "" || ids[t.ID] {
			return fmt.Errorf("%w: duplicate or empty deleted device id %q", ErrInvalid, t.ID)
		}
		ids[t.ID] = true
		// Lenient on purpose: a tombstone is history, and tightening the
		// device name rules later must not make an existing state.json
		// unreadable. Only sanity (UTF-8, bounded size) is checked.
		if !utf8.ValidString(t.Name) || len(t.Name) > maxTombstoneName {
			return fmt.Errorf("%w: deleted device %s name is not UTF-8 or longer than %d bytes", ErrInvalid, t.ID, maxTombstoneName)
		}
		a := t.TunnelIP.Addr()
		if !a.Is4() || t.TunnelIP.Bits() != 32 {
			return fmt.Errorf("%w: deleted device %q tunnel IP %s is not an IPv4 /32", ErrInvalid, t.Name, t.TunnelIP)
		}
		if devIPs[a] {
			return fmt.Errorf("%w: tunnel IP %s of deleted device %q is in use", ErrInvalid, a, t.Name)
		}
		devIPs[a] = true
		if t.PublicKey != "" {
			if !validKey(t.PublicKey) || t.PublicKey == st.ServerPublicKey || pubKeys[t.PublicKey] {
				return fmt.Errorf("%w: deleted device %q public key is invalid or reused", ErrInvalid, t.Name)
			}
			pubKeys[t.PublicKey] = true
		}
		if t.DeletedAt.IsZero() {
			return fmt.Errorf("%w: deleted device %q has no deleted_at", ErrInvalid, t.Name)
		}
	}
	live := map[string]bool{}
	for _, d := range st.Devices {
		live[d.ID] = true
	}

	svcIDs := map[string]bool{}
	svcNames := map[string]bool{}
	svcIPs := map[netip.Addr]bool{}
	for _, sv := range st.Services {
		if sv.ID == "" || svcIDs[sv.ID] || ids[sv.ID] {
			return fmt.Errorf("%w: duplicate or empty service id %q", ErrInvalid, sv.ID)
		}
		svcIDs[sv.ID] = true
		if err := validateName("service", sv.Name); err != nil {
			return err
		}
		key := strings.ToLower(sv.Name)
		if svcNames[key] {
			return fmt.Errorf("%w: service name %q already used", ErrInvalid, sv.Name)
		}
		svcNames[key] = true
		if !sc.Contains(sv.VirtualIP) || reserved(sc, sv.VirtualIP) {
			return fmt.Errorf("%w: service %q virtual IP %s is not a usable address in %s", ErrInvalid, sv.Name, sv.VirtualIP, sc)
		}
		if svcIPs[sv.VirtualIP] {
			return fmt.Errorf("%w: virtual IP %s already used by another service", ErrInvalid, sv.VirtualIP)
		}
		svcIPs[sv.VirtualIP] = true
		if sv.Port == 0 || sv.TargetPort == 0 {
			return fmt.Errorf("%w: service %q ports must be 1-65535", ErrInvalid, sv.Name)
		}
		if sv.Proto != TCP && sv.Proto != UDP {
			return fmt.Errorf("%w: service %q proto must be tcp or udp", ErrInvalid, sv.Name)
		}
		h := sv.TargetHost
		if h == "" || len(h) > 253 || strings.ContainsFunc(h, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '/' }) {
			return fmt.Errorf("%w: service %q target host is not a valid host name or IP", ErrInvalid, sv.Name)
		}
		if sv.HTTPCompat && (sv.Proto != TCP || !endpoint.Valid(net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(int(sv.TargetPort))))) {
			return fmt.Errorf("%w: HTTP compatibility requires TCP and a valid target host", ErrInvalid)
		}
	}

	seen := map[Grant]bool{}
	for _, g := range st.Grants {
		if !live[g.DeviceID] {
			return fmt.Errorf("%w: grant references unknown device %q", ErrInvalid, g.DeviceID)
		}
		if !svcIDs[g.ServiceID] {
			return fmt.Errorf("%w: grant references unknown service %q", ErrInvalid, g.ServiceID)
		}
		if seen[g] {
			return fmt.Errorf("%w: duplicate grant %s -> %s", ErrInvalid, g.DeviceID, g.ServiceID)
		}
		seen[g] = true
	}
	return st.validateClaims(live)
}

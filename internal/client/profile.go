package client

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/profilecheck"
)

const (
	// SchemaVersion is the profile.json schema written by this version.
	SchemaVersion = profilecheck.SchemaVersion
	// DefaultName is the profile used when -name is not given.
	DefaultName = "home"
	// DefaultMTU applies when the .conf sets none (WireGuard's default).
	DefaultMTU = 1420
	// MaxEndpoints bounds the endpoint priority list.
	MaxEndpoints = profilecheck.MaxEndpoints
	// MaxForwards bounds the forward list.
	MaxForwards = 64
)

// ErrProfile reports an invalid profile, endpoint or forward.
var ErrProfile = errors.New("client")

// Profile is the non-secret part of a client profile (profile.json). The
// device private key and the preshared key live in secrets.dpapi.
type Profile struct {
	Schema              int            `json:"schema"`
	Name                string         `json:"name"`
	Address             netip.Prefix   `json:"address"` // device tunnel IP, /32
	DNS                 []netip.Addr   `json:"dns,omitempty"`
	MTU                 int            `json:"mtu"`
	ServerPublicKey     keys.PublicKey `json:"server_public_key"`
	PresharedKey        bool           `json:"preshared_key"` // secrets.dpapi holds one
	AllowedIPs          []netip.Prefix `json:"allowed_ips"`
	PersistentKeepalive int            `json:"persistent_keepalive"`
	// Endpoints is the server address priority list, first = preferred.
	// It lives here, not in the .conf (a .conf holds at most one).
	Endpoints []string  `json:"endpoints"`
	Forwards  []Forward `json:"forwards"`
	// ConsoleSPKISHA256 is the console TLS pin (64 lowercase hex) the
	// profile was claimed with; empty for an imported profile. Kept for
	// a later re-claim or JSON claim against the same console.
	ConsoleSPKISHA256 string `json:"console_spki_sha256,omitempty"`
	// Catalog metadata is supplied by a client-key claim. Imported and
	// older profiles keep these empty; the console origin is never inferred.
	DeviceID       string `json:"device_id,omitempty"`
	ConsoleOrigin  string `json:"console_origin,omitempty"`
	CatalogVersion int    `json:"catalog_version,omitempty"`
	// APIPrefix is the well-known public console API mount ("/lazywolf")
	// when device APIs are not at the origin root. Empty means /api/ at
	// the origin. It is a path prefix only; ConsoleOrigin stays a host.
	APIPrefix string `json:"api_prefix,omitempty"`
	// RelayURL and RelaySPKISHA256 come from a claim reply's relay object.
	// The HELLO secret is sealed separately in relay.dpapi (not here).
	RelayURL        string `json:"relay_url,omitempty"`         // host:port
	RelaySPKISHA256 string `json:"relay_spki_sha256,omitempty"` // 64 lowercase hex
	// Path is the last known connect path from claim or catalog ("direct" or
	// "relay-tls"). On connect, a catalog-capable client refreshes this.
	Path string `json:"path,omitempty"`
}

// Forward maps a local listener to a virtual service behind the tunnel.
// A TCP and a UDP forward may share a listen address:port.
type Forward struct {
	Proto  string         `json:"proto"` // "tcp" or "udp"
	Listen netip.AddrPort `json:"listen"`
	Target netip.AddrPort `json:"target"`
}

func (f Forward) String() string {
	return f.Proto + " " + f.Listen.String() + " -> " + f.Target.String()
}

// ValidName accepts 1-32 of [a-z0-9_-], starting with a letter or digit,
// excluding Windows reserved device names.
func ValidName(name string) error {
	if err := profilecheck.Name(name, true); err != nil {
		return fmt.Errorf("%w: profile %s", ErrProfile, err)
	}
	return nil
}

// NewProfile builds a profile from a parsed .conf. The .conf Endpoint, if
// any, becomes endpoint #1. Keys are not copied (see Secrets).
func NewProfile(name string, c *Conf) (*Profile, error) {
	p := &Profile{
		Schema:              SchemaVersion,
		Name:                name,
		Address:             c.Address,
		DNS:                 slices.Clone(c.DNS),
		MTU:                 c.MTU,
		ServerPublicKey:     c.PeerPublicKey,
		PresharedKey:        c.HasPSK,
		AllowedIPs:          slices.Clone(c.AllowedIPs),
		PersistentKeepalive: c.PersistentKeepalive,
		Endpoints:           []string{},
		Forwards:            []Forward{},
	}
	if p.MTU == 0 {
		p.MTU = DefaultMTU
	}
	if c.Endpoint != "" {
		p.Endpoints = append(p.Endpoints, c.Endpoint)
	}
	return p, p.Validate()
}

// Validate checks every field; Load calls it on profile.json.
func (p *Profile) Validate() error {
	inv := func(what string) error { return fmt.Errorf("%w: profile: %s", ErrProfile, what) }
	if err := profilecheck.Schema(p.Schema); err != nil {
		return inv(err.Error())
	}
	if err := ValidName(p.Name); err != nil {
		return err
	}
	if err := profilecheck.Validate(profilecheck.Fields{
		Address: p.Address, DNS: p.DNS, MTU: p.MTU, ServerPublicKey: p.ServerPublicKey,
		AllowedIPs: p.AllowedIPs, PersistentKeepalive: p.PersistentKeepalive,
		Endpoints: p.Endpoints, ConsoleSPKISHA256: p.ConsoleSPKISHA256,
	}, false); err != nil {
		return inv(err.Error())
	}
	if claimuri.LooksLikeClaim(p.DeviceID) || len(p.DeviceID) > 64 {
		return inv("device id invalid")
	}
	if p.CatalogVersion != 0 || p.ConsoleOrigin != "" || p.APIPrefix != "" {
		if p.CatalogVersion != devicecatalog.Version || devicecatalog.ValidateOrigin(p.ConsoleOrigin) != nil ||
			!devicecatalog.ValidDeviceID(p.DeviceID) || !p.PresharedKey || p.ConsoleSPKISHA256 == "" {
			return inv("device catalog metadata is incomplete or unsupported")
		}
		if _, err := devicecatalog.CanonicalAPIPrefix(p.APIPrefix); err != nil {
			return inv("api prefix is unsupported")
		}
	}
	if len(p.Forwards) > MaxForwards {
		return inv(fmt.Sprintf("more than %d forwards", MaxForwards))
	}
	for i, f := range p.Forwards {
		if err := p.CheckForward(f, false); err != nil {
			return err
		}
		if slices.ContainsFunc(p.Forwards[:i], f.sameListen) {
			return inv("two forwards share a protocol and listen address")
		}
	}
	return nil
}

// sameListen reports whether o uses f's protocol and listen address.
func (f Forward) sameListen(o Forward) bool { return o.Proto == f.Proto && o.Listen == f.Listen }

// cutProto strips an optional "tcp:" or "udp:" prefix; none means tcp.
func cutProto(spec string) (proto, rest string) {
	spec = strings.TrimSpace(spec)
	for _, p := range []string{"tcp", "udp"} {
		if r, ok := strings.CutPrefix(spec, p+":"); ok {
			return p, r
		}
	}
	return "tcp", spec
}

// ParseForward parses "[udp:|tcp:][host:]port=ip:port". A bare port
// listens on 127.0.0.1; no prefix means TCP.
func ParseForward(spec string) (Forward, error) {
	if claimuri.LooksLikeClaim(spec) {
		return Forward{}, fmt.Errorf("%w: forward: %s", ErrProfile, claimuri.NotA("a forward spec"))
	}
	bad := func(what string) (Forward, error) {
		return Forward{}, fmt.Errorf("%w: forward %q: %s (want [udp:][127.0.0.1:]port=ip:port)", ErrProfile, spec, what)
	}
	proto, rest := cutProto(spec)
	l, t, ok := strings.Cut(rest, "=")
	if !ok {
		return bad("missing =")
	}
	listen, err := parseListen(l)
	if err != nil {
		return bad("listen address invalid")
	}
	target, err := netip.ParseAddrPort(strings.TrimSpace(t))
	if err != nil {
		return bad("target must be ip:port")
	}
	return Forward{Proto: proto, Listen: listen, Target: target}, nil
}

// parseListen accepts "port" (127.0.0.1) or "ip:port".
func parseListen(s string) (netip.AddrPort, error) {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(n)), nil
	}
	return netip.ParseAddrPort(s)
}

// CheckForward validates f against the profile: TCP or UDP; listen on IPv4
// loopback (any IPv4 address only with allowLAN, a later run option);
// target an IPv4 address inside AllowedIPs, not this device; ports 1-65535.
func (p *Profile) CheckForward(f Forward, allowLAN bool) error {
	bad := func(what string) error { return fmt.Errorf("%w: forward %s: %s", ErrProfile, f, what) }
	switch {
	case f.Proto != "tcp" && f.Proto != "udp":
		return bad("proto must be tcp or udp")
	case !f.Listen.IsValid() || !f.Listen.Addr().Is4() || f.Listen.Port() == 0:
		return bad("listen must be IPv4 address:port with port 1-65535")
	case !allowLAN && !f.Listen.Addr().IsLoopback():
		return bad("listen must be a loopback address (127.x.x.x)")
	case allowLAN && f.Listen.Addr().IsUnspecified():
		return bad("listen must be a specific local address, not 0.0.0.0 (all interfaces)")
	case allowLAN && (f.Listen.Addr().IsMulticast() || f.Listen.Addr() == netip.AddrFrom4([4]byte{255, 255, 255, 255})):
		return bad("listen must be a unicast address")
	case !f.Target.IsValid() || !f.Target.Addr().Is4() || f.Target.Port() == 0:
		return bad("target must be IPv4 address:port with port 1-65535")
	case f.Target.Addr() == p.Address.Addr():
		return bad("target is this device's own tunnel address")
	case !slices.ContainsFunc(p.AllowedIPs, func(a netip.Prefix) bool { return a.Contains(f.Target.Addr()) }):
		return bad("target is outside the profile's AllowedIPs")
	}
	return nil
}

// AddForward validates and appends f; a listen address may be used once.
func (p *Profile) AddForward(f Forward) error {
	if err := p.CheckForward(f, false); err != nil {
		return err
	}
	if slices.ContainsFunc(p.Forwards, f.sameListen) {
		return fmt.Errorf("%w: forward: %s %s is already forwarded", ErrProfile, f.Proto, f.Listen)
	}
	if len(p.Forwards) >= MaxForwards {
		return fmt.Errorf("%w: forward: at most %d forwards", ErrProfile, MaxForwards)
	}
	p.Forwards = append(p.Forwards, f)
	return nil
}

// RemoveForward removes the forward whose protocol and listen address
// match spec ("[udp:][ip:]port", or a full "listen=target" spec, whose
// target must match too; no prefix means tcp).
func (p *Profile) RemoveForward(spec string) (Forward, error) {
	if claimuri.LooksLikeClaim(spec) {
		return Forward{}, fmt.Errorf("%w: forward rm: %s", ErrProfile, claimuri.NotA("a forward"))
	}
	var match func(Forward) bool
	if strings.Contains(spec, "=") {
		f, err := ParseForward(spec)
		if err != nil {
			return Forward{}, err
		}
		match = func(o Forward) bool { return f.sameListen(o) && o.Target == f.Target }
	} else {
		proto, rest := cutProto(spec)
		l, err := parseListen(rest)
		if err != nil {
			return Forward{}, fmt.Errorf("%w: forward rm: want [udp:][127.0.0.1:]port or a full listen=target spec", ErrProfile)
		}
		match = Forward{Proto: proto, Listen: l}.sameListen
	}
	i := slices.IndexFunc(p.Forwards, match)
	if i < 0 {
		return Forward{}, fmt.Errorf("%w: forward %q not found", ErrProfile, spec)
	}
	f := p.Forwards[i]
	p.Forwards = slices.Delete(p.Forwards, i, i+1)
	return f, nil
}

// AddEndpoint validates ep and appends it, or puts it first. Endpoints
// compare case-insensitively.
func (p *Profile) AddEndpoint(ep string, first bool) error {
	ep = strings.TrimSpace(ep)
	if err := CheckEndpoint(ep); err != nil {
		return fmt.Errorf("%w: endpoint: %v", ErrProfile, err)
	}
	if slices.ContainsFunc(p.Endpoints, func(o string) bool { return strings.EqualFold(o, ep) }) {
		return fmt.Errorf("%w: endpoint %s is already in the list", ErrProfile, ep)
	}
	if len(p.Endpoints) >= MaxEndpoints {
		return fmt.Errorf("%w: endpoint: at most %d endpoints", ErrProfile, MaxEndpoints)
	}
	if first {
		p.Endpoints = slices.Insert(p.Endpoints, 0, ep)
	} else {
		p.Endpoints = append(p.Endpoints, ep)
	}
	return nil
}

// RemoveEndpoint removes ep (case-insensitive).
func (p *Profile) RemoveEndpoint(ep string) error {
	if claimuri.LooksLikeClaim(ep) {
		return fmt.Errorf("%w: endpoint rm: %s", ErrProfile, claimuri.NotA("an endpoint"))
	}
	i := slices.IndexFunc(p.Endpoints, func(o string) bool { return strings.EqualFold(o, strings.TrimSpace(ep)) })
	if i < 0 {
		return fmt.Errorf("%w: endpoint %q not found", ErrProfile, ep)
	}
	p.Endpoints = slices.Delete(p.Endpoints, i, i+1)
	return nil
}

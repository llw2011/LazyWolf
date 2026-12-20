package lwmobile

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/profilecheck"
	"lazywolf/internal/tlspin"
)

const (
	schemaVersion  = profilecheck.SchemaVersion
	maxEndpoints   = profilecheck.MaxEndpoints
	maxProfileJSON = 64 << 10
	defaultMTU     = 1420
)

// routedRanges are the tunnel's own ranges (docs/android-design.md section
// 6): addresses that exist only behind the server, so an endpoint inside
// them can never be reached. Other allowed_ips (a home LAN, say) are fine
// for endpoints: the app excludes itself from the VPN
// (addDisallowedApplication) and protect()s its UDP socket, so
// wireguard-go's own packets never enter the tunnel and cannot loop.
var (
	deviceRange  = netip.MustParsePrefix("10.66.66.0/24")
	serviceRange = netip.MustParsePrefix("10.66.67.0/24")
	routedRanges = []netip.Prefix{deviceRange, serviceRange}
)

// profile is the app's profile.json: the fields of the Windows
// profile.json (no forwards: Android has a real TUN), plus the optional
// resolver (IPv4 host:port used for endpoint names; empty = system) and
// the device id and name from the claim reply. No key material.
type profile struct {
	Schema              int            `json:"schema"`
	Name                string         `json:"name"`
	DeviceID            string         `json:"device_id,omitempty"`
	DeviceName          string         `json:"device_name,omitempty"`
	Address             netip.Prefix   `json:"address"`
	DNS                 []netip.Addr   `json:"dns,omitempty"`
	MTU                 int            `json:"mtu"`
	ServerPublicKey     keys.PublicKey `json:"server_public_key"`
	PresharedKey        bool           `json:"preshared_key"`
	AllowedIPs          []netip.Prefix `json:"allowed_ips"`
	PersistentKeepalive int            `json:"persistent_keepalive"`
	Endpoints           []string       `json:"endpoints"`
	Resolver            string         `json:"resolver,omitempty"`
	ConsoleSPKISHA256   string         `json:"console_spki_sha256,omitempty"`
	ConsoleOrigin       string         `json:"console_origin,omitempty"`
	CatalogVersion      int            `json:"catalog_version,omitempty"`
	APIPrefix           string         `json:"api_prefix,omitempty"`
	// RelayURL and RelaySPKISHA256 come from a claim reply's relay object.
	// The HELLO secret is sealed separately by Kotlin (not here).
	RelayURL        string `json:"relay_url,omitempty"`         // host:port
	RelaySPKISHA256 string `json:"relay_spki_sha256,omitempty"` // 64 lowercase hex
	// Path is the last known connect path ("direct" or "relay-tls").
	Path string `json:"path,omitempty"`
}

// parseProfile decodes and validates profile JSON. Its errors name the
// problem, never a value: a pasted claim link must not come back.
func parseProfile(s string) (*profile, error) {
	if len(s) > maxProfileJSON {
		return nil, errorf(CodeProfile, "profile: JSON longer than %d bytes", maxProfileJSON)
	}
	// The optional console_origin is intentionally an HTTPS URL. Reject claim
	// capabilities globally; ordinary URLs are checked by each typed field.
	if claimuri.LooksLikeClaimLink(s) {
		return nil, errorf(CodeProfile, "profile: %s", claimuri.NotA("a profile"))
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()
	var p profile
	if err := dec.Decode(&p); err != nil {
		return nil, jsonError(err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errorf(CodeProfile, "profile: trailing data after the JSON object")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func jsonError(err error) error {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		return errorf(CodeProfile, "profile: not valid JSON (byte %d)", se.Offset)
	case errors.As(err, &te):
		return errorf(CodeProfile, "profile: field %s has the wrong type", te.Field)
	case strings.HasPrefix(err.Error(), "json: unknown field"):
		return errorf(CodeProfile, "profile: unknown field")
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errorf(CodeProfile, "profile: empty or truncated JSON")
	}
	return errorf(CodeProfile, "profile: a field has an invalid value (address, dns, allowed_ips or server_public_key)")
}

// validate uses the same common rules as the Windows profile without importing
// its platform code. Android requires endpoints and validates device/catalog
// metadata here; Windows keeps its own filename and forward constraints.
func (p *profile) validate() error {
	inv := func(what string) error { return errorf(CodeProfile, "profile: %s", what) }
	if err := profilecheck.Schema(p.Schema); err != nil {
		return inv(err.Error())
	}
	if err := validName(p.Name); err != nil {
		return err
	}
	if claimuri.LooksLikeClaim(p.DeviceID) || claimuri.LooksLikeClaim(p.DeviceName) || len(p.DeviceID) > 64 || len(p.DeviceName) > 256 {
		return inv("device id or name invalid")
	}
	if err := profilecheck.Validate(profilecheck.Fields{
		Address: p.Address, DNS: p.DNS, MTU: p.MTU, ServerPublicKey: p.ServerPublicKey,
		AllowedIPs: p.AllowedIPs, PersistentKeepalive: p.PersistentKeepalive,
		Endpoints: p.Endpoints, Resolver: p.Resolver, ConsoleSPKISHA256: p.ConsoleSPKISHA256,
	}, true); err != nil {
		return inv(err.Error())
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
	if err := validateRelayFields(p.RelayURL, p.RelaySPKISHA256); err != nil {
		return inv(err.Error())
	}
	switch strings.TrimSpace(p.Path) {
	case "", "direct", "relay-tls":
	default:
		return inv("path is not direct or relay-tls")
	}
	return nil
}

// validateRelayFields accepts both empty (no relay) or a complete pair.
func validateRelayFields(url, spki string) error {
	url, spki = strings.TrimSpace(url), strings.TrimSpace(spki)
	if url == "" && spki == "" {
		return nil
	}
	if url == "" || spki == "" {
		return errors.New("relay_url and relay_spki_sha256 must both be set")
	}
	if strings.Contains(url, "://") {
		return errors.New("relay_url must be host:port")
	}
	host, port, err := net.SplitHostPort(url)
	if err != nil || host == "" || port == "" {
		return errors.New("relay_url must be host:port")
	}
	pin, err := tlspin.Parse(spki)
	if err != nil || pin.IsZero() {
		return errors.New("relay_spki_sha256 is not a TLS pin")
	}
	return nil
}

// validName: 1-32 of a-z 0-9 _ -, starting with a letter or digit (the
// Windows rule without its reserved device names).
func validName(name string) error {
	if err := profilecheck.Name(name, false); err != nil {
		return errorf(CodeProfile, "profile: %s", err)
	}
	return nil
}

// resolver is the DNS server for endpoint names (invalid = system).
func (p *profile) resolver() netip.AddrPort {
	ap, _ := netip.ParseAddrPort(p.Resolver)
	return ap
}

// loops reports the tunnel's own range a resolved endpoint address falls
// into, if any: the startup self-check of docs/android-design.md section
// 2. Such an endpoint is skipped.
func (p *profile) loops(a netip.Addr) (netip.Prefix, bool) {
	return inPrefixes(routedRanges, a)
}

// inAllowed reports the allowed_ips prefix an endpoint address falls
// into. That is only worth a log line (see routedRanges), never a skip.
func (p *profile) inAllowed(a netip.Addr) (netip.Prefix, bool) {
	return inPrefixes(p.AllowedIPs, a)
}

func inPrefixes(ps []netip.Prefix, a netip.Addr) (netip.Prefix, bool) {
	a = a.Unmap()
	for _, pfx := range ps {
		if pfx.Contains(a) {
			return pfx, true
		}
	}
	return netip.Prefix{}, false
}

// errLoop marks an endpoint refused by the self-check.
var errLoop = errors.New("resolves into the tunnel's own range (10.66.66.0/24 or 10.66.67.0/24), which only exists behind the server; skipped")

// staticLoop refuses a profile whose endpoints are all IP literals inside
// the tunnel's own ranges: no network is needed to know it cannot work.
func (p *profile) staticLoop() error {
	for _, e := range p.Endpoints {
		ap, err := netip.ParseAddrPort(e)
		if err != nil {
			return nil
		}
		if _, bad := p.loops(ap.Addr()); !bad {
			return nil
		}
	}
	return errorf(CodeLoop, "every endpoint is inside the tunnel's own range (10.66.66.0/24, 10.66.67.0/24); refusing to start: %w", errLoop)
}

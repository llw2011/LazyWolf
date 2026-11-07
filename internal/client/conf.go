package client

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"lazywolf/internal/keys"
)

// MaxConfSize bounds an imported .conf file.
const MaxConfSize = 64 << 10

// ErrConf reports an invalid or unsupported .conf. Messages name the line
// and key, never a value (values may be keys).
var ErrConf = errors.New("client: .conf")

// Conf is a WireGuard client config (.conf, wg-quick / WireGuard-app
// format) as the LazyWolf client uses it: one [Interface] and one [Peer]
// (the LazyWolf server). PrivateKey and PresharedKey are secret: call Zero
// when done.
type Conf struct {
	PrivateKey          keys.PrivateKey
	Address             netip.Prefix // the device tunnel IP, IPv4 /32
	DNS                 []netip.Addr // optional
	MTU                 int          // 0 = not set
	PeerPublicKey       keys.PublicKey
	PresharedKey        keys.PresharedKey
	HasPSK              bool
	Endpoint            string // optional; host:port
	AllowedIPs          []netip.Prefix
	PersistentKeepalive int // 0 = off
}

// Zero wipes the secret keys.
func (c *Conf) Zero() {
	c.PrivateKey.Zero()
	c.PresharedKey.Zero()
}

// unsupported lists keys that are valid in wg-quick or WireGuard-app
// configs but are refused by the LazyWolf client, with the reason.
var unsupported = map[string]string{
	"listenport":           "the client binds an ephemeral UDP port",
	"fwmark":               "the client creates no adapter or routes",
	"table":                "the client creates no adapter or routes",
	"saveconfig":           "the client never rewrites the .conf",
	"preup":                "the client never runs scripts",
	"postup":               "the client never runs scripts",
	"predown":              "the client never runs scripts",
	"postdown":             "the client never runs scripts",
	"includedapplications": "per-app tunnelling does not apply to local forwards",
	"excludedapplications": "per-app tunnelling does not apply to local forwards",
}

// keySection maps each supported key to its section.
var keySection = map[string]string{
	"privatekey": "[interface]", "address": "[interface]", "dns": "[interface]", "mtu": "[interface]",
	"publickey": "[peer]", "presharedkey": "[peer]", "endpoint": "[peer]", "allowedips": "[peer]", "persistentkeepalive": "[peer]",
}

// listKeys may repeat (their values accumulate, as in wg-quick); every
// other key may appear only once.
var listKeys = map[string]bool{"address": true, "dns": true, "allowedips": true}

// ParseConf parses a .conf strictly: sections [Interface] and [Peer]
// exactly once each, only known keys, scalar keys once, comments (# to end
// of line), CRLF and a UTF-8 BOM tolerated. Required: PrivateKey, Address,
// PublicKey, AllowedIPs. IPv6 addresses and prefixes are refused (the
// client is IPv4 only). text is not modified; the caller wipes it.
func ParseConf(text []byte) (Conf, error) {
	var c Conf
	if err := parseConf(&c, text); err != nil {
		c.Zero()
		return Conf{}, err
	}
	return c, nil
}

func parseConf(c *Conf, text []byte) error {
	if len(text) > MaxConfSize {
		return fmt.Errorf("%w: file larger than %d bytes", ErrConf, MaxConfSize)
	}
	text = bytes.TrimPrefix(text, []byte("\xef\xbb\xbf"))
	seen := map[string]bool{}
	sections := map[string]bool{}
	section := ""
	var addrs []netip.Prefix
	for n, line := range bytes.Split(text, []byte("\n")) {
		n++
		if i := bytes.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if line[0] == '[' {
			s := strings.ToLower(string(line))
			switch {
			case s != "[interface]" && s != "[peer]":
				return fmt.Errorf("%w: line %d: unknown section (only [Interface] and [Peer])", ErrConf, n)
			case sections[s] && s == "[peer]":
				return fmt.Errorf("%w: line %d: more than one [Peer]; the LazyWolf client talks to one server", ErrConf, n)
			case sections[s]:
				return fmt.Errorf("%w: line %d: duplicate [Interface]", ErrConf, n)
			}
			sections[s] = true
			section = s
			continue
		}
		k, v, ok := bytes.Cut(line, []byte("="))
		if !ok || section == "" {
			return fmt.Errorf("%w: line %d: not a key = value line inside a section", ErrConf, n)
		}
		key := strings.ToLower(string(bytes.TrimSpace(k)))
		v = bytes.TrimSpace(v)
		if why, ok := unsupported[key]; ok {
			return fmt.Errorf("%w: line %d: %s is not supported (%s)", ErrConf, n, key, why)
		}
		want, known := keySection[key]
		if !known {
			return fmt.Errorf("%w: line %d: unknown key %s", ErrConf, n, key)
		}
		if want != section {
			return fmt.Errorf("%w: line %d: %s belongs in %s", ErrConf, n, key, want)
		}
		if seen[key] && !listKeys[key] {
			return fmt.Errorf("%w: line %d: duplicate %s", ErrConf, n, key)
		}
		seen[key] = true
		if len(v) == 0 {
			return fmt.Errorf("%w: line %d: empty %s", ErrConf, n, key)
		}
		if err := setKey(c, key, v, &addrs); err != nil {
			return fmt.Errorf("%w: line %d: %s %s", ErrConf, n, key, err.Error())
		}
	}
	if !sections["[interface]"] || !sections["[peer]"] {
		return fmt.Errorf("%w: needs an [Interface] and a [Peer] section", ErrConf)
	}
	for _, k := range []string{"privatekey", "address", "publickey", "allowedips"} {
		if !seen[k] {
			return fmt.Errorf("%w: missing %s", ErrConf, k)
		}
	}
	if len(addrs) != 1 {
		return fmt.Errorf("%w: address must be exactly one IPv4 address (the device tunnel IP)", ErrConf)
	}
	c.Address = addrs[0]
	if c.PrivateKey.IsZero() {
		return fmt.Errorf("%w: privatekey is all zeros", ErrConf)
	}
	pub, err := c.PrivateKey.PublicKey()
	if err != nil {
		return fmt.Errorf("%w: privatekey is unusable", ErrConf)
	}
	if pub == c.PeerPublicKey {
		return fmt.Errorf("%w: [Peer] publickey is this device's own key", ErrConf)
	}
	if slices.ContainsFunc(c.AllowedIPs, func(p netip.Prefix) bool { return p.Contains(c.Address.Addr()) && p.Bits() == 32 }) {
		return fmt.Errorf("%w: allowedips contains the device's own address", ErrConf)
	}
	return nil
}

// setKey parses one value. Errors are short phrases without the value.
func setKey(c *Conf, key string, v []byte, addrs *[]netip.Prefix) error {
	invalid := errors.New("is invalid")
	switch key {
	case "privatekey":
		k, err := keys.ParsePrivateKey(v)
		if err != nil {
			return invalid
		}
		c.PrivateKey = k
		k.Zero()
	case "presharedkey":
		k, err := keys.ParsePresharedKey(v)
		if err != nil {
			return invalid
		}
		c.PresharedKey, c.HasPSK = k, true
		k.Zero()
	case "publickey":
		k, err := keys.ParsePublicKey(string(v))
		if err != nil {
			return invalid
		}
		c.PeerPublicKey = k
	case "address":
		for _, f := range splitList(v) {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				a, aerr := netip.ParseAddr(f)
				if aerr != nil {
					return invalid
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			if !p.Addr().Is4() {
				return errors.New("must be IPv4 (the LazyWolf client is IPv4 only)")
			}
			if p.Bits() != 32 {
				return errors.New("must be a single address (/32)")
			}
			*addrs = append(*addrs, p)
		}
	case "dns":
		for _, f := range splitList(v) {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return errors.New("search domains are not supported (IP addresses only)")
			}
			if !a.Is4() || a.Zone() != "" {
				return errors.New("must be IPv4 (the LazyWolf client is IPv4 only)")
			}
			if !slices.Contains(c.DNS, a) {
				c.DNS = append(c.DNS, a)
			}
		}
	case "mtu":
		m, err := strconv.Atoi(string(v))
		if err != nil || m < 1280 || m > 1500 {
			return errors.New("must be 1280-1500")
		}
		c.MTU = m
	case "endpoint":
		if err := CheckEndpoint(string(v)); err != nil {
			if errors.Is(err, ErrIPv6Endpoint) {
				return errors.New("IPv6 endpoint refused: " + ErrIPv6Endpoint.Error())
			}
			return errors.New("must be host:port (a DNS name or IPv4 address, port 1-65535)")
		}
		c.Endpoint = string(v)
	case "allowedips":
		for _, f := range splitList(v) {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return invalid
			}
			if !p.Addr().Is4() {
				return errors.New("must be IPv4 prefixes (the LazyWolf client is IPv4 only)")
			}
			p = p.Masked()
			if !slices.Contains(c.AllowedIPs, p) {
				c.AllowedIPs = append(c.AllowedIPs, p)
			}
		}
	case "persistentkeepalive":
		if strings.EqualFold(string(v), "off") {
			c.PersistentKeepalive = 0
			return nil
		}
		k, err := strconv.Atoi(string(v))
		if err != nil || k < 0 || k > 65535 {
			return errors.New("must be 0-65535 or off")
		}
		c.PersistentKeepalive = k
	}
	return nil
}

func splitList(v []byte) []string {
	var out []string
	for _, f := range strings.Split(string(v), ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out
}

// Package clientconf builds and parses the WireGuard client config
// (wg-quick / WireGuard-app format) that a claim delivers to a device.
//
// The config holds the device private key and the PSK. It is built into
// a caller-owned []byte (never a string) so the caller can wipe it after
// writing it to the client; Config.Zero wipes the parsed keys. Nothing in
// this package logs or persists anything.
package clientconf

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

// PersistentKeepalive keeps NAT mappings open for roaming clients (plan
// section 5.4).
const PersistentKeepalive = 25

// Config is one device's client config.
type Config struct {
	PrivateKey keys.PrivateKey // secret
	Address    netip.Prefix    // the device tunnel IP /32
	DNS        netip.Addr      // the server tunnel IP (in-tunnel resolver)
	MTU        int

	PeerPublicKey       keys.PublicKey    // server
	PresharedKey        keys.PresharedKey // secret
	Endpoint            string            // host:port
	AllowedIPs          []netip.Prefix    // server tunnel IP /32 + service CIDR only
	PersistentKeepalive int
}

// FromDelivery assembles the config of a just-consumed claim. It copies
// priv and dl.PSK; the caller still wipes its own copies, and must Zero
// the returned Config.
func FromDelivery(priv *keys.PrivateKey, dl *store.Delivery) Config {
	server := store.ServerIP(dl.Settings.DeviceCIDR)
	return Config{
		PrivateKey:          *priv,
		Address:             dl.Device.TunnelIP,
		DNS:                 server,
		MTU:                 dl.Settings.MTU,
		PeerPublicKey:       dl.ServerPublicKey,
		PresharedKey:        dl.PSK,
		Endpoint:            dl.Settings.Endpoint,
		AllowedIPs:          []netip.Prefix{netip.PrefixFrom(server, 32), dl.Settings.ServiceCIDR.Masked()},
		PersistentKeepalive: PersistentKeepalive,
	}
}

// Zero wipes the secret keys.
func (c *Config) Zero() {
	c.PrivateKey.Zero()
	c.PresharedKey.Zero()
}

// Append appends the config text to dst. The result contains secrets:
// wipe it (clear) once delivered.
func (c *Config) Append(dst []byte) []byte {
	dst = append(dst, "[Interface]\nPrivateKey = "...)
	dst = c.PrivateKey.AppendBase64(dst)
	dst = append(dst, "\nAddress = "...)
	dst = c.Address.AppendTo(dst)
	dst = append(dst, "\nDNS = "...)
	dst = c.DNS.AppendTo(dst)
	dst = append(dst, "\nMTU = "...)
	dst = strconv.AppendInt(dst, int64(c.MTU), 10)
	dst = append(dst, "\n\n[Peer]\nPublicKey = "...)
	dst = append(dst, c.PeerPublicKey.String()...)
	dst = append(dst, "\nPresharedKey = "...)
	dst = c.PresharedKey.AppendBase64(dst)
	dst = append(dst, "\nEndpoint = "...)
	dst = append(dst, c.Endpoint...)
	dst = append(dst, "\nAllowedIPs = "...)
	for i, p := range c.AllowedIPs {
		if i > 0 {
			dst = append(dst, ", "...)
		}
		dst = p.AppendTo(dst)
	}
	dst = append(dst, "\nPersistentKeepalive = "...)
	dst = strconv.AppendInt(dst, int64(c.PersistentKeepalive), 10)
	return append(dst, '\n')
}

var errSyntax = errors.New("clientconf: invalid config")

// Parse reads a config produced by Append, strictly: exactly one
// [Interface] and one [Peer] section, only the keys Append writes, each
// once, all present. Errors name the line and key, never a value.
func Parse(text []byte) (Config, error) {
	var c Config
	ok, err := parse(&c, text)
	if err != nil {
		c.Zero()
		return Config{}, err
	}
	for _, k := range []string{"privatekey", "address", "dns", "mtu", "publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"} {
		if !ok[k] {
			c.Zero()
			return Config{}, fmt.Errorf("%w: missing %s", errSyntax, k)
		}
	}
	return c, nil
}

func parse(c *Config, text []byte) (map[string]bool, error) {
	seen := map[string]bool{}
	section := ""
	sections := map[string]bool{}
	for n, line := range bytes.Split(text, []byte("\n")) {
		n++
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			section = strings.ToLower(string(line))
			if section != "[interface]" && section != "[peer]" || sections[section] {
				return nil, fmt.Errorf("%w: line %d: unexpected section", errSyntax, n)
			}
			sections[section] = true
			continue
		}
		k, v, found := bytes.Cut(line, []byte("="))
		if !found || section == "" {
			return nil, fmt.Errorf("%w: line %d: not a key = value line", errSyntax, n)
		}
		key := strings.ToLower(string(bytes.TrimSpace(k)))
		v = bytes.TrimSpace(v)
		inIface := section == "[interface]"
		if seen[key] {
			return nil, fmt.Errorf("%w: line %d: duplicate %s", errSyntax, n, key)
		}
		seen[key] = true
		bad := func() error { return fmt.Errorf("%w: line %d: invalid %s", errSyntax, n, key) }
		var err error
		switch {
		case key == "privatekey" && inIface:
			c.PrivateKey, err = keys.ParsePrivateKey(v)
		case key == "address" && inIface:
			c.Address, err = netip.ParsePrefix(string(v))
			if err == nil && (!c.Address.Addr().Is4() || c.Address.Bits() != 32) {
				err = bad()
			}
		case key == "dns" && inIface:
			c.DNS, err = netip.ParseAddr(string(v))
		case key == "mtu" && inIface:
			c.MTU, err = strconv.Atoi(string(v))
			if err == nil && (c.MTU < 1280 || c.MTU > 1500) {
				err = bad()
			}
		case key == "publickey" && !inIface:
			c.PeerPublicKey, err = keys.ParsePublicKey(string(v))
		case key == "presharedkey" && !inIface:
			c.PresharedKey, err = keys.ParsePresharedKey(v)
		case key == "endpoint" && !inIface:
			c.Endpoint = string(v)
			err = store.ValidateEndpoint(c.Endpoint)
		case key == "allowedips" && !inIface:
			for _, f := range strings.Split(string(v), ",") {
				p, perr := netip.ParsePrefix(strings.TrimSpace(f))
				if perr != nil || p != p.Masked() {
					err = bad()
					break
				}
				c.AllowedIPs = append(c.AllowedIPs, p)
			}
		case key == "persistentkeepalive" && !inIface:
			c.PersistentKeepalive, err = strconv.Atoi(string(v))
			if err == nil && (c.PersistentKeepalive < 0 || c.PersistentKeepalive > 65535) {
				err = bad()
			}
		default:
			return nil, fmt.Errorf("%w: line %d: unexpected key %s in %s", errSyntax, n, key, section)
		}
		if err != nil {
			return nil, bad() // never wrap err: it could quote a value
		}
	}
	if !sections["[interface]"] || !sections["[peer]"] {
		return nil, fmt.Errorf("%w: needs [Interface] and [Peer]", errSyntax)
	}
	return seen, nil
}

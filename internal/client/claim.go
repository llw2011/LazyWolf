package client

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

// Claim: `lazywolf client claim <https://host:7660/claim/<token>>
// -tls-spki-sha256 <hex>` (client-design sections 2, 4 and 6).
//
// The protocol (link and pin parsing, the pinned client, the probe, the
// POST and the reply checks, which failures burn the link) is in
// internal/claimclient, shared with the Android binding
// (mobile/lwmobile). This file adds what is Windows-only: the profile
// directory and DPAPI. Two modes:
//
//   - Client key (the default, client-key/1 consoles): the key pair is
//     generated here, only the public key is sent, and the console
//     answers with JSON holding the tunnel settings and the PSK. An
//     older console fails with a clear message and the link unused.
//     There is no automatic fallback.
//   - Server key (-server-key, ClaimOptions.ServerKey): the console
//     generates the key pair and answers with the device .conf as
//     application/octet-stream, holding the private key and the PSK.
//
// Secrets are kept in memory only, never written to disk in plain text,
// sealed into secrets.dpapi and wiped (best effort) afterwards. The token
// never appears in an error or a log line.

// ErrClaim wraps every claim failure.
var ErrClaim = claimclient.ErrClaim

// ErrNoPin reports a missing, zero or unreadable -tls-spki-sha256.
var ErrNoPin = claimclient.ErrNoPin

// DefaultClaimTimeout bounds the whole claim exchange.
const DefaultClaimTimeout = claimclient.DefaultTimeout

// ParseClaimPin reads the -tls-spki-sha256 value (claimclient.ParsePin).
// Empty, malformed and all-zero pins are refused.
func ParseClaimPin(s string) (tlspin.Pin, error) { return claimclient.ParsePin(s) }

// ClaimOptions tune Claim; the zero value is the default.
type ClaimOptions struct {
	Timeout time.Duration // whole exchange (DefaultClaimTimeout)
	// ServerKey uses the older contract: the console generates the key
	// pair and sends the private key in a .conf. Off by default; never
	// chosen automatically.
	ServerKey bool
}

// ClaimResult describes a claimed profile.
type ClaimResult struct {
	Profile *Profile
	Link    string // the link without its token
	// ClientKey: the key pair was generated here; the private key never
	// left this machine.
	ClientKey bool
}

// Claim fetches a device config through the one-time link rawURL, checking
// the console TLS key against pin, and creates profile name from it. The
// profile must not exist yet; that, the link and the pin are checked
// before any connection (so a refused claim does not burn the link). On
// failure no profile is left behind. Errors never contain the token.
func Claim(ctx context.Context, dataDir, name, rawURL string, pin tlspin.Pin, opt ClaimOptions) (*ClaimResult, error) {
	if pin.IsZero() {
		return nil, ErrNoPin
	}
	link, err := claimclient.ParseLink(rawURL)
	if err != nil {
		return nil, err
	}
	if _, err := checkNew(dataDir, name, "claim"); err != nil {
		return nil, err
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = DefaultClaimTimeout
	}
	hc, err := claimclient.NewHTTPClient(pin, timeout)
	if err != nil {
		return nil, err
	}
	if !opt.ServerKey {
		p, err := claimClientKey(ctx, hc, dataDir, name, link, pin)
		if err != nil {
			return nil, link.Scrub(err)
		}
		return &ClaimResult{Profile: p, Link: link.Redacted(), ClientKey: true}, nil
	}
	conf, err := claimclient.FetchConf(ctx, hc, link)
	if err != nil {
		return nil, link.Scrub(err)
	}
	defer clear(conf)
	p, err := importConf(dataDir, name, conf, func(p *Profile) error {
		p.Endpoints = claimclient.Endpoints(link.Hostname, p.Endpoints)
		p.ConsoleSPKISHA256 = pin.String()
		return nil
	})
	if err != nil {
		return nil, link.Scrub(notSaved(link, err))
	}
	return &ClaimResult{Profile: p, Link: link.Redacted()}, nil
}

// notSaved reports a local failure after the console delivered.
func notSaved(link claimclient.Link, err error) error {
	return fmt.Errorf("%w: %s: %w; the link is now used and the device is active on the server, but nothing was saved here: ask the admin to revoke the device and issue a new link", ErrClaim, link.Redacted(), err)
}

// claimClientKey generates the key pair, runs the client-key claim and
// seals the result into a new profile.
func claimClientKey(ctx context.Context, hc *http.Client, dataDir, name string, link claimclient.Link, pin tlspin.Pin) (*Profile, error) {
	priv, err := keys.NewPrivateKey()
	if err != nil {
		return nil, fmt.Errorf("%w: generating the key pair: %v; the link is still unused", ErrClaim, err)
	}
	defer priv.Zero()
	pub, err := priv.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("%w: deriving the public key: %v; the link is still unused", ErrClaim, err)
	}
	r, err := claimclient.ClaimKey(ctx, hc, link, pub)
	if err != nil {
		return nil, err
	}
	defer r.Zero()
	c := Conf{
		Address: r.Address, DNS: r.DNS, MTU: r.MTU, PeerPublicKey: r.ServerPublicKey,
		PresharedKey: r.PresharedKey, HasPSK: true, AllowedIPs: r.AllowedIPs,
		PersistentKeepalive: r.PersistentKeepalive, PrivateKey: priv,
	}
	defer c.Zero()
	p, err := importParsed(dataDir, name, &c, func(p *Profile) error {
		p.Endpoints = claimclient.Endpoints(link.Hostname, r.Endpoints)
		p.ConsoleSPKISHA256 = pin.String()
		p.DeviceID = r.DeviceID
		if r.CatalogVersion == devicecatalog.Version {
			p.ConsoleOrigin = "https://" + link.Host
			p.CatalogVersion = devicecatalog.Version
			p.APIPrefix = r.APIPrefix
		}
		if r.Relay != nil {
			p.RelayURL = r.Relay.URL
			p.RelaySPKISHA256 = r.Relay.SPKISHA256
		}
		if r.Path != "" {
			p.Path = r.Path
		}
		return nil
	})
	if err != nil {
		return nil, notSaved(link, err)
	}
	if r.Relay != nil {
		dir, derr := Dir(dataDir, name)
		if derr != nil {
			_ = Remove(dataDir, name)
			return nil, notSaved(link, derr)
		}
		if err := SaveRelaySecret(dir, r.Relay.Secret); err != nil {
			_ = Remove(dataDir, name)
			return nil, notSaved(link, err)
		}
	}
	return p, nil
}

package client

import (
	"context"
	"errors"
	"net/netip"
	"slices"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

// FetchServices reads only this device's authorized virtual services over
// pinned HTTPS. It neither claims a device nor changes a profile or tunnel.
// Older/imported profiles return ErrUnsupported without making a request.
// The caller owns s and must zero it after use; FetchServices keeps no keys.
func FetchServices(ctx context.Context, p *Profile, s *Secrets) (devicecatalog.Reply, error) {
	if p == nil {
		return devicecatalog.Reply{}, ErrProfile
	}
	if err := p.Validate(); err != nil {
		return devicecatalog.Reply{}, err
	}
	if p.CatalogVersion != devicecatalog.Version {
		return devicecatalog.Reply{}, devicecatalog.ErrUnsupported
	}
	if s == nil || !s.HasPSK || s.PresharedKey.IsZero() {
		return devicecatalog.Reply{}, errors.New("client: service catalog needs the sealed device key")
	}
	pin, err := tlspin.Parse(p.ConsoleSPKISHA256)
	if err != nil {
		return devicecatalog.Reply{}, ErrProfile
	}
	r, err := devicecatalog.Fetch(ctx, p.ConsoleOrigin, pin, p.DeviceID, p.ServerPublicKey, s.PresharedKey)
	if err != nil {
		return devicecatalog.Reply{}, err
	}
	for _, service := range r.Services {
		ip, _ := netip.ParseAddr(service.VirtualIP) // reply validation checked it
		if ip == p.Address.Addr() || !slices.ContainsFunc(p.AllowedIPs, func(a netip.Prefix) bool { return a.Contains(ip) }) {
			return devicecatalog.Reply{}, devicecatalog.ErrReply
		}
	}
	return r, nil
}

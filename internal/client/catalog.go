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
	r, _, err := FetchServicesPrefix(ctx, p, s)
	return r, err
}

// FetchServicesPrefix is FetchServices and also returns the prefix that
// produced the catalog ("" or the well-known public mount). Callers that
// want to remember a discovered prefix persist it themselves; this
// function does not write the profile.
func FetchServicesPrefix(ctx context.Context, p *Profile, s *Secrets) (devicecatalog.Reply, string, error) {
	return fetchCatalog(ctx, p, s, false)
}

// FetchDesktopCatalog opts in to isolated windows. A command line client
// that only knows how to forward ports must never advertise this capability.
func FetchDesktopCatalog(ctx context.Context, p *Profile, s *Secrets) (devicecatalog.Reply, string, error) {
	return fetchCatalog(ctx, p, s, true)
}

func fetchCatalog(ctx context.Context, p *Profile, s *Secrets, windows bool) (devicecatalog.Reply, string, error) {
	if p == nil {
		return devicecatalog.Reply{}, "", ErrProfile
	}
	if err := p.Validate(); err != nil {
		return devicecatalog.Reply{}, "", err
	}
	if p.CatalogVersion != devicecatalog.Version {
		return devicecatalog.Reply{}, "", devicecatalog.ErrUnsupported
	}
	if s == nil || !s.HasPSK || s.PresharedKey.IsZero() {
		return devicecatalog.Reply{}, "", errors.New("client: service catalog needs the sealed device key")
	}
	pin, err := tlspin.Parse(p.ConsoleSPKISHA256)
	if err != nil {
		return devicecatalog.Reply{}, "", ErrProfile
	}
	fetch := devicecatalog.FetchWithPrefix
	if windows {
		fetch = devicecatalog.FetchWithBrowsers
	}
	r, used, err := fetch(ctx, p.ConsoleOrigin, p.APIPrefix, pin, p.DeviceID, p.ServerPublicKey, s.PresharedKey)
	if err != nil {
		return devicecatalog.Reply{}, "", err
	}
	for _, service := range r.Services {
		ip, _ := netip.ParseAddr(service.VirtualIP) // reply validation checked it
		if ip == p.Address.Addr() || !slices.ContainsFunc(p.AllowedIPs, func(a netip.Prefix) bool { return a.Contains(ip) }) {
			return devicecatalog.Reply{}, "", devicecatalog.ErrReply
		}
	}
	return r, used, nil
}

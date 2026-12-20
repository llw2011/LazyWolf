package client

import (
	"context"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

// Every connected desktop keeps one authenticated catalog stream, including
// plain direct mode. The stream is the server's presence signal and carries
// grant changes; in direct mode OnCatalog applies neither peers nor launches,
// so a push can never switch an existing direct connection into mesh mode.
func (t *Tunnel) startCatalogWatch(p *Profile, s *Secrets, opt RunOptions) {
	if t == nil || p == nil || s == nil {
		return
	}
	if p.CatalogVersion != devicecatalog.Version || p.ConsoleOrigin == "" || p.DeviceID == "" {
		return
	}
	pin, err := tlspin.Parse(p.ConsoleSPKISHA256)
	if err != nil || pin.IsZero() {
		return
	}
	token, err := devicecatalog.DeriveToken(s.PresharedKey, p.ServerPublicKey, p.DeviceID)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(t.ctx)
	t.catalogCancel = cancel
	stream := devicecatalog.PeerStream{
		Origin: p.ConsoleOrigin, APIPrefix: p.APIPrefix, DeviceID: p.DeviceID, Pin: pin,
		Logf: t.opt.logf, AppPolicy: opt.Enhanced && !opt.DisableInboundBridge,
		ServiceChecks:        t.serviceChecks,
		Browsers:             opt.windowToken != nil,
		Retry:                t.catalogRetry,
		OnDeviceUnauthorized: opt.OnDeviceUnauthorized,
	}
	stream.OnCatalog = func(r devicecatalog.Reply) {
		if opt.Enhanced {
			t.UpdateMeshPeers(t.syncAccess(r))
		}
		if opt.launchCatalog != nil {
			t.syncLaunch(r)
		}
	}
	if opt.Enhanced {
		stream.OnDisconnect = func(error) {
			t.syncAccess(devicecatalog.Reply{})
			t.UpdateMeshPeers(nil)
		}
	}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		defer clear(token[:])
		stream.Watch(ctx, token, nil)
	}()
}

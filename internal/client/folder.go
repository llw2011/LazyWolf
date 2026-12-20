package client

import (
	"errors"
	"net/http"
	"net/netip"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/folderhelper"
)

// inferServerTunnelIP picks the server tunnel address already present
// in the profile's AllowedIPs. Official configs list that address as a
// /32 (the first host of the device CIDR, e.g. 10.66.66.1/32) plus the
// service CIDR; they do not include a prefix that contains the device's
// own address, so "take .1 of the network that contains self" is wrong.
func inferServerTunnelIP(self netip.Addr, allowed []netip.Prefix) netip.Addr {
	var found netip.Addr
	for _, p := range allowed {
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() != 32 {
			continue
		}
		ip := p.Addr()
		if self.IsValid() && ip == self {
			continue
		}
		if found.IsValid() && found != ip {
			// Official AllowedIPs have a single server /32. If a profile
			// lists more than one, do not guess.
			return netip.Addr{}
		}
		found = ip
	}
	return found
}

// The tunnel owns the listener in both desktop modes. It survives path
// changes and is closed before the netstack. It never binds a host socket.
func (t *Tunnel) startFolderHelper(secrets *Secrets, dir string) {
	p := t.profile
	if t.opt.DisableInboundBridge || p.CatalogVersion != devicecatalog.Version ||
		!secrets.HasPSK || p.DeviceID == "" {
		return
	}
	if t.opt.serviceDir != "" {
		dir = t.opt.serviceDir
	}
	if dir == "" {
		return
	}
	serverIP := inferServerTunnelIP(p.Address.Addr(), p.AllowedIPs)
	if !serverIP.IsValid() {
		t.opt.logf("client: folder sharing requires a unique server tunnel address")
		return
	}
	tok, err := folderhelper.DeriveToken(secrets.PresharedKey, p.ServerPublicKey, p.DeviceID)
	if err != nil {
		t.opt.logf("client: folder sharing credentials unavailable")
		return
	}
	defer clear(tok[:])
	checkToken, err := folderhelper.DeriveCheckToken(secrets.PresharedKey, p.ServerPublicKey, p.DeviceID)
	if err != nil {
		return
	}
	defer clear(checkToken[:])
	ln, err := t.ListenTunnelTCP(folderhelper.Port)
	if err != nil {
		t.opt.logf("client: folder sharing listener unavailable")
		return
	}
	cfg := folderhelper.Config{DeviceID: p.DeviceID, Token: tok, ServerIP: serverIP, DataDir: dir, CheckToken: checkToken}
	enableServiceChecks(&cfg)
	t.serviceChecks = cfg.QueryService != nil
	hs := &http.Server{
		Handler:           cfg.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       35 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	t.closeFolder = func() { _ = hs.Close() }
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.opt.logf("client: folder sharing listener stopped")
		}
	}()
}

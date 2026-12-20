//go:build meshlab && android

package lwmobile

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
)

// LabSession runs the normal mobile Go engine against a memory TUN. It has
// no reference to the app's singleton, VPN file descriptor or saved profiles.
type LabSession struct{ e *engine }

func StartLabSession(addr netip.Addr, hub netip.AddrPort, server keys.PublicKey, private keys.PrivateKey, psk keys.PresharedKey, bind conn.Bind, memory tun.Device, logf func(string, ...any)) (*LabSession, error) {
	defer private.Zero()
	defer psk.Zero()
	p := profile{
		Schema: schemaVersion, Name: "lab", MTU: 1412, Address: netip.MustParsePrefix("10.66.66.3/32"),
		ServerPublicKey: server, PresharedKey: true, PersistentKeepalive: 25,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.66.0/24")}, Endpoints: []string{hub.String()},
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	e := newEngine(deps{
		meshLab: true,
		openTUN: func(int) (tun.Device, error) { return memory, nil },
		closeFD: func(int) {},
		newBind: func() conn.Bind { return bind },
		resolve: func(context.Context, string, netip.AddrPort) (netip.AddrPort, error) { return hub, nil },
		start:   startTunnel, logf: logf,
	})
	if err := e.networkChanged(addr.String()); err != nil {
		return nil, err
	}
	if err := e.start(0, string(raw), private[:], psk[:]); err != nil {
		return nil, err
	}
	s := e.s
	s.wg.Wait()
	if s.core == nil {
		e.stop()
		return nil, errors.New("mobile tunnel startup failed")
	}
	return &LabSession{e}, nil
}

func (s *LabSession) SetPeer(p devicecatalog.Peer) error {
	raw, err := json.Marshal([]devicecatalog.Peer{p})
	if err != nil {
		return err
	}
	return s.e.configureMeshPeers(string(raw))
}

func (s *LabSession) Close() { s.e.stop() }

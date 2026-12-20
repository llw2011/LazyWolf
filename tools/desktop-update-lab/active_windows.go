//go:build windows

package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/engine"
	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

// The synthetic target and WireGuard socket have no caller-supplied address.
// No OS tunnel, routes, DNS settings, imported profiles or disk store.
type activeLab struct {
	catalog devicecatalog.Reply
	engine  *engine.Engine
	target  net.Listener
	stop    context.CancelFunc
	done    chan struct{}
}

// A single immutable startup snapshot. Engine.Start consumes and wipes its
// key map on the initial sync. This fixture never changes the authorization.
type startupView store.EngineView

func (v startupView) EngineView() store.EngineView { return store.EngineView(v) }

func (f *fixture) startActive(p *client.Profile, secrets *client.Secrets, server *keys.PrivateKey) error {
	pub, err := secrets.PrivateKey.PublicKey()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	settings := store.DefaultSettings()
	settings.ListenPort = 0
	settings.ConnectPath, settings.RelayMode = store.ConnectPathDirect, "off"
	svc := store.Service{
		ID: "svc_0000000000000001", Name: "OTA TCP", Proto: store.TCP,
		VirtualIP: netip.MustParseAddr("10.66.67.2"), Port: 9091,
		TargetHost: "127.0.0.1", TargetPort: ln.Addr().(*net.TCPAddr).AddrPort().Port(),
	}
	p.Address = netip.MustParsePrefix("10.66.66.2/32")
	p.MTU = settings.MTU
	p.AllowedIPs = []netip.Prefix{settings.ServiceCIDR}
	p.PersistentKeepalive = 25
	view := store.EngineView{
		Settings: settings,
		Devices: []store.Device{{
			ID: f.id, Name: profileName, Status: store.StatusActive,
			TunnelIP: p.Address, PublicKey: pub.String(),
		}},
		Services: []store.Service{svc},
		Grants:   []store.Grant{{DeviceID: f.id, ServiceID: svc.ID}},
		PSKs:     map[string]keys.PresharedKey{f.id: secrets.PresharedKey},
	}
	defer view.Wipe()
	cfg := engine.DefaultConfig(settings)
	cfg.ListenAddr = netip.MustParseAddr("127.0.0.1")
	cfg.DNSUpstream = netip.MustParseAddrPort("127.0.0.1:9")
	cfg.PrivateKey = *server
	eng, err := engine.Start(cfg, startupView(view))
	cfg.PrivateKey.Zero()
	if err != nil {
		_ = ln.Close()
		return err
	}
	a := f.active
	a.engine = eng
	a.catalog = devicecatalog.Reply{
		Format: devicecatalog.Format, ConnectPath: store.ConnectPathDirect,
		Services: []devicecatalog.Service{{
			ID: svc.ID, Name: svc.Name, Proto: "tcp", VirtualIP: svc.VirtualIP.String(), Port: int(svc.Port),
		}},
	}
	if eng.ListenPort() == 0 || a.catalog.Validate() != nil {
		_ = eng.Close()
		_ = ln.Close()
		return os.ErrInvalid
	}
	// A single literal loopback endpoint also constrains the desktop's UDP
	// bind. The authenticated catalog enables only a random local TCP port.
	p.Endpoints = []string{netip.AddrPortFrom(cfg.ListenAddr, eng.ListenPort()).String()}
	ctx, stop := context.WithCancel(context.Background())
	a.done, a.stop, a.target = make(chan struct{}), stop, ln
	go func() {
		defer close(a.done)
		for stream := 1; stream <= 32; stream++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.proveStream(ctx, conn, stream)
		}
	}()
	return nil
}

func (a *activeLab) close() {
	if a.stop != nil {
		// Keep ownership of the target port until the engine is closed.
		_ = a.engine.Close()
		a.stop()
		_ = a.target.Close()
		<-a.done
	}
}

// Only a fixed request receives a fixed response. Stream numbers distinguish
// a retained connection from a client that reopened a socket after the OTA.
func (f *fixture) proveStream(ctx context.Context, conn net.Conn, stream int) {
	defer conn.Close()
	unblock := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer unblock()
	var count int
	record := func(event string) error {
		return f.writeEvent(map[string]any{"event": event, "stream": stream, "count": count})
	}
	var request [4]byte
	for count < 2048 {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadFull(conn, request[:]); err != nil || string(request[:]) != "PING" {
			return
		}
		if count == 0 {
			st := f.active.engine.Status()
			if len(st.Peers) != 1 || st.Peers[0].LastHandshake.IsZero() ||
				st.Peers[0].Endpoint.Addr() != netip.MustParseAddr("127.0.0.1") ||
				st.Peers[0].Flows == 0 || record("stream_open") != nil {
				return
			}
			defer record("stream_close")
		}
		if _, err := io.WriteString(conn, "PONG"); err != nil {
			return
		}
		count++
		if record("stream_ping") != nil {
			return
		}
	}
}

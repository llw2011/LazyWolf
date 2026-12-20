//go:build meshlab && windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/engine"
	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

type source struct{ view store.EngineView }

func (s source) EngineView() store.EngineView {
	v := s.view
	v.PSKs = maps.Clone(v.PSKs)
	return v
}

func (l *link) await(kind byte, size int) ([]byte, error) {
	select {
	case cmd := <-l.commands:
		if cmd.kind == kind && len(cmd.data) == size {
			return cmd.data, nil
		}
	case <-l.done:
		// The final acknowledgement may be queued immediately before EOF.
		select {
		case cmd := <-l.commands:
			if cmd.kind == kind && len(cmd.data) == size {
				return cmd.data, nil
			}
		default:
		}
	case <-time.After(8 * time.Second):
	}
	return nil, errUSB
}

// Send a new challenge on each trial. A late response from an earlier path
// cannot pass. Both hub ingress counters must agree on where the data went.
func (l *link) measure(hub *engine.Engine, socket *net.UDPConn, stage string, wantHub bool, seconds int) error {
	begin := time.Now()
	var sent, echoes int
	var deltas [2]uint64
	for time.Since(begin) < time.Duration(seconds)*time.Second {
		select {
		case <-l.done:
			return errUSB
		default:
		}
		mux := l.counters()
		before := hub.Status().Peers
		if len(before) != 2 {
			return errors.New("missing hub peers")
		}
		var probe [echoSize]byte
		copy(probe[:], marker)
		rand.Read(probe[len(marker):])
		sent++
		socket.SetDeadline(time.Now().Add(750 * time.Millisecond))
		if _, err := socket.Write(probe[:]); err != nil {
			return err
		}
		var got [echoSize + 1]byte
		matched := false
		for {
			n, err := socket.Read(got[:])
			if err != nil {
				if e, ok := err.(net.Error); ok && e.Timeout() {
					break
				}
				return err
			}
			if bytes.Equal(probe[:], got[:n]) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		echoes++
		after := hub.Status().Peers
		if len(after) != 2 {
			return errors.New("missing hub counters")
		}
		valid := true
		for i, p := range after {
			deltas[i] = p.RxBytes - before[i].RxBytes
			if (wantHub && deltas[i] < echoSize) || (!wantHub && deltas[i] > 512) {
				valid = false
			}
		}
		if valid && l.checkCounters(mux, wantHub) {
			note("%s ok via_hub=%v elapsed=%.2fs trials=%d echoes=%d hub_rx=%d/%d", stage, wantHub, time.Since(begin).Seconds(), sent, echoes, deltas[0], deltas[1])
			return nil
		}
		time.Sleep(400 * time.Millisecond) // bounded synthetic traffic during convergence
	}
	return fmt.Errorf("%s timeout trials=%d echoes=%d last_hub_rx=%d/%d", stage, sent, echoes, deltas[0], deltas[1])
}

func run(o *options) error {
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(o.usb))
	if err != nil {
		return err
	}
	note("ready USB TCP=%d", o.usb.Port())
	ln.SetDeadline(time.Now().Add(40 * time.Second))
	c, err := ln.AcceptTCP()
	ln.Close()
	if err != nil {
		return err
	}
	l, err := openLink(c, o.usbOnly)
	if err != nil {
		return err
	}
	defer l.close()
	raw, err := l.verify(o, hello, "phone", 32)
	if err != nil {
		return err
	}
	phoneKey := keys.PublicKey(raw)
	if phoneKey.IsZero() {
		return errUSB
	}
	pcKey, err := keys.NewPrivateKey()
	if err != nil {
		return err
	}
	defer pcKey.Zero()
	pcPublic, err := pcKey.PublicKey()
	if err != nil {
		return err
	}
	pcPSK, err := keys.NewPresharedKey()
	if err != nil {
		return err
	}
	defer pcPSK.Zero()
	set := store.DefaultSettings()
	set.ConnectPath, set.RelayMode, set.RelayListen = store.ConnectPathEnhanced, "off", ""
	cfg := engine.DefaultConfig(set)
	cfg.ListenAddr, cfg.ListenPort = loop, 0
	cfg.DNSUpstream = netip.AddrPortFrom(loop, 9)
	cfg.PrivateKey, err = keys.NewPrivateKey()
	if err != nil {
		return err
	}
	defer cfg.PrivateKey.Zero()
	server, err := cfg.PrivateKey.PublicKey()
	if err != nil {
		return err
	}
	src := source{store.EngineView{Generation: 1, Settings: set, PSKs: map[string]keys.PresharedKey{"pc": pcPSK, "mobile": o.psk()},
		Devices: []store.Device{
			{ID: "pc", Name: "pc", PublicKey: pcPublic.String(), TunnelIP: netip.MustParsePrefix(desktopIP + "/32"), Status: store.StatusActive},
			{ID: "mobile", Name: "mobile", PublicKey: phoneKey.String(), TunnelIP: netip.MustParsePrefix(mobileIP + "/32"), Status: store.StatusActive},
		}}}
	src.view.Services = []store.Service{{ID: "echo", VirtualIP: netip.MustParseAddr("10.66.67.2"), Port: echoPort, Proto: store.UDP, TargetHost: mobileIP, TargetPort: echoPort}}
	src.view.AppSessions = map[string]bool{"pc": true, "mobile": true}
	src.view.Grants = []store.Grant{{DeviceID: "pc", ServiceID: "echo"}}
	src.view.NativeDatagrams = map[string]bool{"echo": true}
	defer clear(src.view.PSKs)
	hub, err := engine.Start(cfg, src)
	if err != nil {
		return err
	}
	defer hub.Close()
	p := &client.Profile{Schema: client.SchemaVersion, Name: "lab", Address: src.view.Devices[0].TunnelIP, MTU: set.MTU,
		ServerPublicKey: server, PresharedKey: true, PersistentKeepalive: 25, AllowedIPs: []netip.Prefix{set.DeviceCIDR},
		Endpoints: []string{netip.AddrPortFrom(loop, hub.ListenPort()).String()}}
	s := &client.Secrets{PrivateKey: pcKey, PresharedKey: pcPSK, HasPSK: true}
	opt := client.RunOptions{BindAddr: o.pc, Enhanced: true, DisableInboundBridge: true,
		Logf:         routeLog,
		AutoForwards: []client.Forward{{Proto: "udp", Listen: netip.AddrPortFrom(loop, 0), Target: netip.AddrPortFrom(src.view.Devices[1].TunnelIP.Addr(), echoPort)}}}
	if o.usbOnly {
		opt.BindAddr = loop
		if o.discover {
			l.peer.discovery = &usbDiscovery{local: o.pc}
		}
		opt.SetLabBindWrapper(func(inner conn.Bind) conn.Bind {
			return &loopBind{Bind: inner, hub: netip.AddrPortFrom(loop, hub.ListenPort()), peer: l.peer, virtual: o.nat}
		})
	} else if o.any {
		opt.BindAddr = netip.IPv4Unspecified()
	}
	pc, err := client.StartTunnel(context.Background(), p, s, "", opt)
	s.Zero()
	if err != nil {
		return err
	}
	defer pc.Close()
	note("desktop UDP=%d isolated hub=%d", pc.LocalPort(), hub.ListenPort())
	setupData := append(server[:], pcPublic[:]...)
	setupData = binary.BigEndian.AppendUint16(setupData, pc.LocalPort())
	if err := l.prove(o, setup, "host", setupData); err != nil {
		return err
	}
	if o.observed {
		l.hub.observeSource = o.phone
	}
	l.bridge(hub.ListenPort())
	data, err := l.await(ready, 2)
	if err != nil {
		return err
	}
	first := binary.BigEndian.Uint16(data)
	if first < 1024 {
		return errUSB
	}
	socket, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)), net.UDPAddrFromAddrPort(pc.ListenAddrs()[0]))
	if err != nil {
		return err
	}
	defer socket.Close()
	if err := l.measure(hub, socket, "baseline", true, 8); err != nil {
		return err
	}
	setPeer := func(addrs ...netip.AddrPort) {
		if l.peer != nil {
			if o.discover {
				l.peer.discovery.state.Store(&usbGeneration{inside: addrs[0].Port()})
			} else {
				l.peer.remote.Store(uint32(addrs[0].Port()))
			}
		}
		peer := devicecatalog.Peer{ID: "dev_0000000000000003", Name: "phone", PublicKey: phoneKey.String(), TunnelIP: mobileIP}
		for _, addr := range addrs {
			peer.Endpoints = append(peer.Endpoints, addr.String())
		}
		pc.UpdateMeshPeers([]devicecatalog.Peer{peer})
	}
	var previous netip.AddrPort
	var observed netip.AddrPort
	// The USB hub adapter and desktop UDP socket have different physical
	// paths. Keep the source actually seen by the adapter only after a fresh
	// mobile hub handshake. The desktop address models a private-site hub.
	publish := func(inside uint16, since time.Time) error {
		original := netip.AddrPortFrom(o.phone, inside)
		if !o.observed {
			note("phone UDP=%d, inside candidate only", inside)
			setPeer(original)
			return nil
		}
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
			var authenticated int
			for _, peer := range hub.Status().Peers {
				if peer.DeviceID == "pc" && !peer.LastHandshake.IsZero() ||
					peer.DeviceID == "mobile" && peer.LastHandshake.After(since) && peer.Endpoint == l.hub.addr() {
					authenticated++
				}
			}
			src := l.hub.lastSource.Load()
			if authenticated == 2 && src != nil && *src != observed {
				observed = *src
				viewer := netip.AddrPortFrom(o.pc, pc.LocalPort())
				ordered := devicecatalog.OrderObservedPunchEndpoints([]netip.Addr{o.pc}, []string{original.String()},
					viewer.String(), observed.String(), "", true)
				if len(ordered) == 0 || ordered[0] != observed || observed == original {
					return errors.New("missing authenticated mapped candidate")
				}
				note("private hub adapter observed=%s inside=%s both_authenticated=true", observed, original)
				setPeer(ordered...)
				return nil
			}
			time.Sleep(25 * time.Millisecond) // bounded lab assertion
		}
		return errors.New("no new authenticated hub observation")
	}
	confirmDiscovery := func(inside uint16) error {
		ep := pc.LabEndpoint(phoneKey)
		if !ep.IsValid() {
			return errors.New("no authenticated desktop endpoint")
		}
		unknown := ep.Addr() != o.phone
		changed := ep.Port() != inside
		note("authenticated source=%s advertised=%s:%d unknown_ip=%t port_remapped=%t", ep, o.phone, inside, unknown, changed)
		if previous == ep {
			return errors.New("stale endpoint after rotation")
		}
		if !unknown && !changed {
			note("routed LAN delivery: no translation observed")
		}
		if o.remap && (!changed || previous.Port() == ep.Port()) {
			return errors.New("distinct translated UDP port not demonstrated")
		}
		if o.observed && ep != observed {
			return errors.New("direct source does not match hub observation")
		}
		previous = ep
		return nil
	}
	// Publish to the desktop first, without staging a mobile head start.
	// Any ordering of actual handshakes must come from the clients.
	if o.discover {
		if err := publish(first, start); err != nil {
			return err
		}
	} else {
		note("phone UDP=%d, translated + advertised candidates", first)
		setPeer(netip.AddrPortFrom(o.nat, first), netip.AddrPortFrom(o.phone, first))
	}
	if err := l.send(punch, nil); err != nil {
		return err
	}
	if err := l.measure(hub, socket, "direct", false, 19); err != nil {
		return err
	}
	if o.discover {
		if err := confirmDiscovery(first); err != nil {
			return err
		}
	}
	if o.oneWay {
		// Move outside the most recent handshake's rate limit. Isolate
		// the case where only the mobile replies disappear at the PC.
		time.Sleep(7 * time.Second)
		note("stable direct, dropping replies only")
	}
	if err := l.send(drop, nil); err != nil {
		return err
	}
	if _, err := l.await(drop, 0); err != nil {
		return err
	}
	note("phone process dropping direct UDP")
	if err := l.measure(hub, socket, "fallback", true, 39); err != nil {
		return err
	}
	if err := l.send(restore, nil); err != nil {
		return err
	}
	count, err := l.await(restore, 8)
	if err != nil {
		return err
	}
	if binary.BigEndian.Uint64(count) == 0 {
		return errors.New("no direct drops observed")
	}
	note("phone UDP restored dropped=%d", binary.BigEndian.Uint64(count))
	if err := l.measure(hub, socket, "recovered", false, 35); err != nil {
		return err
	}
	rotated := time.Now()
	if err := l.send(rotate, nil); err != nil {
		return err
	}
	data, err = l.await(ready, 2)
	if err != nil {
		return err
	}
	second := binary.BigEndian.Uint16(data)
	if second < 1024 || first == second {
		return errors.New("phone port did not change")
	}
	if err := publish(second, rotated); err != nil {
		return err
	}
	if err := l.send(punch, nil); err != nil {
		return err
	}
	if err := l.measure(hub, socket, "port-change", false, 29); err != nil {
		return err
	}
	if o.discover {
		if err := confirmDiscovery(second); err != nil {
			return err
		}
	} else if pc.LabEndpoint(phoneKey) != netip.AddrPortFrom(o.nat, second) {
		return errors.New("translated endpoint not confirmed")
	}
	note("new direct endpoint confirmed")
	if err := l.send(finish, nil); err != nil {
		return err
	}
	_, err = l.await(finish, 0)
	return err
}

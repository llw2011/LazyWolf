package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/engine"
	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

// Keep one TCP stream alive across both route changes. Per-peer hub counters
// distinguish real bidirectional forwarding from a successful direct echo.
// All OS sockets bind to loopback; the device addresses exist only in gVisor.
func TestMeshHubDirectHubE2E(t *testing.T) {
	t.Run("withdrawal", func(t *testing.T) { runMeshFailover(t, false, false) })
	t.Run("silent-loss", func(t *testing.T) { runMeshFailover(t, true, false) })
	t.Run("mapping-rotation", func(t *testing.T) { runMeshFailover(t, false, true) })
}

func runMeshFailover(t *testing.T, silentLoss, rotate bool) {
	loop := netip.MustParseAddr("127.0.0.1")
	settings := store.DefaultSettings()
	settings.ConnectPath = store.ConnectPathEnhanced
	settings.RelayMode, settings.RelayListen = "off", ""
	src := &e2eSource{v: store.EngineView{Generation: 1, Settings: settings, PSKs: map[string]keys.PresharedKey{}}}
	creds := [2]testKeys{newTestKeys(t), newTestKeys(t)}
	var peers [2]devicecatalog.Peer
	for i, addr := range []string{"10.66.66.2", "10.66.66.3"} {
		id := []string{"d1", "d2"}[i]
		pub := mustPub(t, creds[i].priv)
		peers[i] = devicecatalog.Peer{ID: id, PublicKey: pub, TunnelIP: addr}
		src.v.Devices = append(src.v.Devices, store.Device{ID: id, Name: id, PublicKey: pub,
			TunnelIP: netip.MustParsePrefix(addr + "/32"), Status: store.StatusActive})
		src.v.PSKs[id] = creds[i].psk
	}
	// The synthetic echo listeners are the only two authorized applications.
	src.v.Services = []store.Service{
		{ID: "echo", VirtualIP: netip.MustParseAddr("10.66.67.2"), Port: 8080, Proto: store.TCP, TargetHost: peers[1].TunnelIP, TargetPort: 8080},
		{ID: "probe", VirtualIP: netip.MustParseAddr("10.66.67.3"), Port: 31001, Proto: store.UDP, TargetHost: peers[1].TunnelIP, TargetPort: 31001},
	}
	src.v.AppSessions = map[string]bool{peers[0].ID: true, peers[1].ID: true}
	src.v.Grants = []store.Grant{{DeviceID: peers[0].ID, ServiceID: "echo"}, {DeviceID: peers[0].ID, ServiceID: "probe"}}
	if silentLoss {
		src.v.NativeDatagrams = map[string]bool{"probe": true}
	}
	cfg := engine.DefaultConfig(settings)
	cfg.ListenAddr, cfg.ListenPort = loop, 0
	cfg.DNSUpstream = netip.AddrPortFrom(loop, 9)
	cfg.PrivateKey = newTestKeys(t).priv
	serverKey, err := cfg.PrivateKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	hub, err := engine.Start(cfg, src)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	var clients [2]*Tunnel
	for i, device := range src.v.Devices {
		p := &Profile{Schema: SchemaVersion, Name: device.Name, Address: device.TunnelIP, MTU: settings.MTU,
			ServerPublicKey: serverKey, PresharedKey: true, PersistentKeepalive: 25,
			AllowedIPs: []netip.Prefix{settings.DeviceCIDR}, Endpoints: []string{netip.AddrPortFrom(loop, hub.ListenPort()).String()}}
		s := &Secrets{PrivateKey: creds[i].priv, PresharedKey: creds[i].psk, HasPSK: true}
		opt := RunOptions{BindAddr: loop, Enhanced: true, DisableInboundBridge: true, Peers: []devicecatalog.Peer{peers[1-i]}}
		if i == 0 {
			opt.AutoForwards = []Forward{{Proto: "tcp", Listen: netip.AddrPortFrom(loop, 0),
				Target: netip.AddrPortFrom(src.v.Devices[1].TunnelIP.Addr(), 8080)}}
		}
		if silentLoss {
			// Enable UDP on both stacks. Only client 0 sends application probes.
			opt.AutoForwards = append(opt.AutoForwards, Forward{Proto: "udp", Listen: netip.AddrPortFrom(loop, 0),
				Target: netip.AddrPortFrom(src.v.Devices[1-i].TunnelIP.Addr(), 31001)})
		}
		clients[i], err = StartTunnel(context.Background(), p, s, "", opt)
		s.Zero()
		if err != nil {
			t.Fatal(err)
		}
		defer clients[i].Close()
	}
	waitFor(t, "both hub handshakes", func() bool {
		ps := hub.Status().Peers
		return len(ps) == 2 && !ps[0].LastHandshake.IsZero() && !ps[1].LastHandshake.IsZero()
	})
	ln, err := clients[1].ListenTunnelTCP(8080)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	conn, err := net.DialTimeout("tcp4", clients[0].ListenAddrs()[0].String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echo := func(stage string, viaHub bool) {
		t.Helper()
		before := hub.Status().Peers
		data := bytes.Repeat([]byte(stage), 2048)
		got := make([]byte, len(data))
		_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
		if _, err := conn.Write(data); err != nil {
			t.Fatalf("%s write: %v", stage, err)
		}
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s echo mismatch: %v", stage, err)
		}
		after := hub.Status().Peers
		if len(before) != 2 || len(after) != 2 {
			t.Fatalf("%s: missing hub peer counters", stage)
		}
		for i, p := range after {
			// Allow for control frames and delayed TCP ACKs during direct UDP.
			delta := p.RxBytes - before[i].RxBytes
			if (viaHub && delta < uint64(len(data))) || (!viaHub && delta > 1024) {
				t.Fatalf("%s: hub received %d bytes from peer %d, expected hub=%t", stage, delta, i, viaHub)
			}
		}
	}
	echo("initial", true)
	var gate *meshUDPGate
	if silentLoss || rotate {
		gate = newMeshUDPGate(t, clients)
		defer gate.stop()
	}
	for i, c := range clients {
		// The public catalog deliberately rejects 127.0.0.1. Inject only the
		// test address; handshake, status callback and route promotion are real.
		c.mesh.mu.Lock()
		st := c.mesh.states[peers[1-i].ID]
		target := netip.AddrPortFrom(loop, clients[1-i].LocalPort())
		if gate != nil {
			target = gate.addr
		}
		st.candidates = []netip.AddrPort{target}
		c.tryMeshCandidateLocked(c.core.Load(), st, 0)
		c.mesh.mu.Unlock()
	}
	for i, c := range clients {
		waitFor(t, "direct UDP", func() bool {
			c.mesh.mu.Lock()
			defer c.mesh.mu.Unlock()
			return c.mesh.states[peers[1-i].ID].direct
		})
	}
	echo("direct", false)
	if rotate {
		// Invalidate a working NAT binding immediately after confirmation.
		// Both peers still have a valid session inside the WG rekey limit.
		// A keepalive or a fresh-looking old timestamp must not promote it.
		next := newMeshUDPGate(t, clients)
		defer next.stop()
		gate.blocked.Store(true)
		since := time.Now()
		for i, c := range clients {
			c.mesh.mu.Lock()
			st := c.mesh.states[peers[1-i].ID]
			st.candidates = []netip.AddrPort{next.addr}
			c.tryMeshCandidateLocked(c.core.Load(), st, 0)
			c.mesh.mu.Unlock()
		}
		for i, c := range clients {
			waitForD(t, 13*time.Second, "authenticated replacement mapping", func() bool {
				c.mesh.mu.Lock()
				defer c.mesh.mu.Unlock()
				st := c.mesh.states[peers[1-i].ID]
				hs, ep, ok := c.core.Load().MeshPeerLive(st.pub)
				return ok && st.direct && ep == next.addr && !hs.Before(since)
			})
		}
		echo("rotated", false)
		return
	}
	if gate != nil {
		gate.verifyFailover(t, clients, peers, echo)
		return
	}
	for i, c := range clients {
		c.UpdateMeshPeers([]devicecatalog.Peer{peers[1-i]}) // endpoint withdrawn
	}
	echo("fallback", true)
}

// Both clients see one fixed UDP endpoint. Dropping only the forwarded
// datagrams leaves sockets, catalog entries and the two hub paths intact.
type meshUDPGate struct {
	addr    netip.AddrPort
	stop    func()
	blocked atomic.Bool
	dropped atomic.Uint64
}

func newMeshUDPGate(t *testing.T, clients [2]*Tunnel) *meshUDPGate {
	t.Helper()
	loop := netip.MustParseAddr("127.0.0.1")
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
	if err != nil {
		t.Fatal(err)
	}
	gate := &meshUDPGate{addr: netip.AddrPortFrom(loop, uint16(sock.LocalAddr().(*net.UDPAddr).Port))}
	a := netip.AddrPortFrom(loop, clients[0].LocalPort())
	b := netip.AddrPortFrom(loop, clients[1].LocalPort())
	done := make(chan struct{})
	gate.stop = func() {
		sock.Close()
		<-done
	}
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, from, err := sock.ReadFromUDPAddrPort(buf)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("direct gate read: %v", err)
				}
				return
			}
			var to netip.AddrPort
			switch netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) {
			case a:
				to = b
			case b:
				to = a
			default:
				continue
			}
			if gate.blocked.Load() {
				gate.dropped.Add(1)
				continue
			}
			if _, err := sock.WriteToUDPAddrPort(buf[:n], to); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("direct gate forward: %v", err)
				return
			}
		}
	}()
	return gate
}

func (gate *meshUDPGate) verifyFailover(t *testing.T, clients [2]*Tunnel, peers [2]devicecatalog.Peer, echo func(string, bool)) {
	t.Helper()
	addr := tcpip.FullAddress{NIC: clientNIC, Addr: tcpip.AddrFrom4(clients[1].self.As4()), Port: 31001}
	receiver, err := gonet.DialUDP(clients[1].stack, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.UDPAddrFromAddrPort(clients[0].ListenAddrs()[1]))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	// One-way probes avoid relying on TCP's exponential retransmission
	// schedule. The original TCP stream checks both directions at each stage.
	probe := func(seq int, timeout time.Duration) bool {
		t.Helper()
		data := fmt.Appendf(nil, "mesh-probe-%d", seq)
		if _, err := sender.Write(data); err != nil {
			t.Fatal(err)
		}
		_ = receiver.SetReadDeadline(time.Now().Add(timeout))
		var buf [64]byte
		n, err := receiver.Read(buf[:])
		if err != nil {
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				return false
			}
			t.Fatal(err)
		}
		if !bytes.Equal(buf[:n], data) {
			t.Fatalf("probe %d: unexpected payload %q", seq, buf[:n])
		}
		return true
	}
	routes := func() (direct [2]bool) {
		t.Helper()
		for i, c := range clients {
			c.mesh.mu.Lock()
			st := c.mesh.states[peers[1-i].ID]
			unchanged := st != nil && len(st.candidates) == 1 && st.candidates[0] == gate.addr
			if unchanged {
				direct[i] = st.direct
			}
			c.mesh.mu.Unlock()
			if !unchanged {
				t.Fatalf("client %d: silent loss changed the only candidate", i)
			}
		}
		return
	}
	if !probe(0, 2*time.Second) {
		t.Fatal("direct UDP preflight failed before packet loss")
	}
	start := time.Now()
	gate.blocked.Store(true)
	for seq := 1; ; seq++ {
		if probe(seq, 250*time.Millisecond) {
			if gate.dropped.Load() == 0 || routes() != [2]bool{} {
				t.Fatalf("probe %d arrived without two-sided fallback: direct=%v dropped=%d", seq, routes(), gate.dropped.Load())
			}
			break
		}
		if time.Since(start) > 30*time.Second {
			t.Fatalf("no delivery after %d one-way probes: direct=%v dropped=%d", seq, routes(), gate.dropped.Load())
		}
	}
	t.Logf("hub delivery after %s, dropped %d direct packets", time.Since(start), gate.dropped.Load())
	echo("silent-fallback", true)
	start = time.Now()
	gate.blocked.Store(false)
	waitForD(t, 15*time.Second, "both clients to restore direct UDP after silent loss", func() bool {
		return routes() == [2]bool{true, true}
	})
	echo("recovered", false)
	t.Logf("direct delivery restored after %s", time.Since(start))

	// Catalog filtering can withdraw just one side's last candidate.
	// Network reachability is unchanged, but the withdrawing side must
	// stop answering direct challenges, or its peer will reject hub traffic.
	start = time.Now()
	clients[0].UpdateMeshPeers([]devicecatalog.Peer{peers[1]})
	for seq := 1; !probe(-seq, 250*time.Millisecond); seq++ {
		if time.Since(start) > 20*time.Second {
			t.Fatal("one-sided withdrawal left hub traffic black-holed")
		}
	}
	clients[1].mesh.mu.Lock()
	remaining := clients[1].mesh.states[peers[0].ID]
	valid := !remaining.direct && len(remaining.candidates) == 1 && remaining.candidates[0] == gate.addr
	clients[1].mesh.mu.Unlock()
	if !valid {
		t.Fatal("other peer must demote without receiving a catalog update")
	}
	echo("asymmetric-fallback", true)
}

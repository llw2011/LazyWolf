package tunnel_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"lazywolf/internal/keys"
	"lazywolf/internal/tunnel"
	"lazywolf/internal/wgnet"
)

func TestMeshPeerDirectUDPHandshake(t *testing.T) {
	aPriv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	bPriv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	aPub, err := aPriv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	bPub, err := bPriv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	loopback := netip.MustParseAddr("127.0.0.1")
	aTun, aNet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.66.2")}, nil, 1412)
	if err != nil {
		t.Fatal(err)
	}
	bTun, bNet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.66.3")}, nil, 1412)
	if err != nil {
		t.Fatal(err)
	}

	logs := []string{}
	logf := func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	aBind := &wgnet.UDPBind{Addr: loopback}
	bBind := &wgnet.UDPBind{Addr: loopback}
	aDev := device.NewDevice(aTun, aBind, &device.Logger{Verbosef: logf, Errorf: logf})
	bDev := device.NewDevice(bTun, bBind, &device.Logger{Verbosef: logf, Errorf: logf})
	t.Cleanup(aDev.Close)
	t.Cleanup(bDev.Close)

	if err := aDev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\n", aPriv[:])); err != nil {
		t.Fatal(err)
	}
	if err := bDev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\n", bPriv[:])); err != nil {
		t.Fatal(err)
	}
	if err := aDev.Up(); err != nil {
		t.Fatal(err)
	}
	if err := bDev.Up(); err != nil {
		t.Fatal(err)
	}
	aPort, bPort := aBind.BoundPort(), bBind.BoundPort()
	if aPort == 0 || bPort == 0 {
		t.Fatalf("ports a=%d b=%d", aPort, bPort)
	}

	if err := aDev.IpcSet(fmt.Sprintf("public_key=%x\nreplace_allowed_ips=true\nallowed_ip=10.66.66.3/32\nendpoint=127.0.0.1:%d\npersistent_keepalive_interval=1\n", bPub[:], bPort)); err != nil {
		t.Fatal(err)
	}
	if err := bDev.IpcSet(fmt.Sprintf("public_key=%x\nreplace_allowed_ips=true\nallowed_ip=10.66.66.2/32\nendpoint=127.0.0.1:%d\npersistent_keepalive_interval=1\n", aPub[:], aPort)); err != nil {
		t.Fatal(err)
	}

	ln, err := bNet.ListenTCP(&net.TCPAddr{IP: net.IP{10, 66, 66, 3}, Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write(buf)
	}()

	time.Sleep(200 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := aNet.DialContext(ctx, "tcp", "10.66.66.3:9")
	if err != nil {
		t.Fatalf("direct dial: %v (a=%d b=%d)\nlogs:\n%s", err, aPort, bPort, stringsJoin(logs))
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q err=%v", buf, err)
	}

	dummyPriv, _ := keys.NewPrivateKey()
	dummyPub, _ := dummyPriv.PublicKey()
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	sep := silent.LocalAddr().(*net.UDPAddr).AddrPort()
	cTun, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.66.9")}, nil, 1412)
	if err != nil {
		t.Fatal(err)
	}
	cPriv, _ := keys.NewPrivateKey()
	bind := &wgnet.UDPBind{Addr: loopback}
	core, err := tunnel.Start(context.Background(), tunnel.Config{
		PrivateKey: &cPriv, ServerPublicKey: dummyPub,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.66.1/32")},
		Endpoints:  []string{sep.String()},
		Resolve:    func(context.Context, string) (netip.AddrPort, error) { return sep, nil },
		TUN:        cTun, Bind: bind,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(core.Close)
	if core.RemoveMeshPeer(dummyPub) == nil || core.ClearMeshPeerRoute(dummyPub) == nil ||
		core.SetMeshPeerEndpoint(dummyPub, sep) == nil {
		t.Fatal("a mesh update must never modify the hub peer")
	}
	if err := core.UpsertMeshPeer(tunnel.MeshPeer{
		PublicKey: bPub,
		AllowedIP: netip.MustParsePrefix("10.66.66.3/32"),
		Endpoint:  netip.AddrPortFrom(loopback, bPort),
		Keepalive: 5,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := core.MeshPeerLive(bPub); !ok {
		t.Fatal("mesh peer missing after UpsertMeshPeer")
	}
}

func stringsJoin(logs []string) string {
	out := ""
	for _, l := range logs {
		out += l + "\n"
	}
	return out
}

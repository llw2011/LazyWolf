package engine

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"lazywolf/internal/store"
	"lazywolf/internal/wgnet"
)

func TestHubForwardOnlyInEnhanced(t *testing.T) {
	e := &Engine{
		cfg:      Config{DeviceCIDR: netip.MustParsePrefix("10.66.66.0/24")},
		serverIP: netip.MustParseAddr("10.66.66.1"),
		tun:      wgnet.NewNetTun(1280),
	}
	defer e.tun.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		bufs := [][]byte{make([]byte, 2048)}
		sizes := make([]int, 1)
		for {
			select {
			case <-done:
				return
			default:
			}
			_, _ = e.tun.Read(bufs, sizes, 0)
		}
	}()
	time.Sleep(10 * time.Millisecond)

	e.setConnectPath(store.ConnectPathDirect)
	devIP := netip.MustParseAddr("10.66.66.2")
	s := &snapshot{devices: map[netip.Addr]*devEntry{devIP: {id: "dev_a", ip: devIP}}}
	e.snap.Store(s)
	src := netip.MustParseAddr("10.66.66.3")
	s.hub.rules = map[hubRule]bool{{src, devIP, 3389, 6}: true}
	pkt := make([]byte, 40)
	pkt[0], pkt[9], pkt[32], pkt[33] = 0x45, 6, 0x50, 2
	binary.BigEndian.PutUint16(pkt[2:], 40)
	binary.BigEndian.PutUint16(pkt[20:], 50000)
	binary.BigEndian.PutUint16(pkt[22:], 3389)
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], devIP.AsSlice())
	if e.hubForward(devIP, pkt) {
		t.Fatal("direct mode must not hub-forward")
	}
	e.setConnectPath(store.ConnectPathEnhanced)
	if !e.hubForward(devIP, pkt) {
		t.Fatal("enhanced mode should forward an explicitly granted connection")
	}
	binary.BigEndian.PutUint16(pkt[22:], 22)
	if e.hubForward(devIP, pkt) {
		t.Fatal("unpublished TCP port authorized")
	}
	if e.hubForward(netip.MustParseAddr("10.66.66.9"), pkt) {
		t.Fatal("unknown device must not hub-forward")
	}
}

func TestHubTCPReplyAndDirection(t *testing.T) {
	viewer := netip.MustParseAddr("10.66.66.2")
	host := netip.MustParseAddr("10.66.66.3")
	p := hubPolicy{rules: map[hubRule]bool{{viewer, host, 22, 6}: true}}
	packet := make([]byte, 40)
	packet[0], packet[9], packet[32] = 0x45, 6, 0x50
	binary.BigEndian.PutUint16(packet[2:], 40)
	copy(packet[12:], host.AsSlice())
	copy(packet[16:], viewer.AsSlice())
	binary.BigEndian.PutUint16(packet[20:], 22)
	for _, tc := range []struct {
		port  uint16
		flags byte
		allow bool
	}{
		{firstClientPort, 0x12, true}, {firstClientPort - 1, 0x12, false}, {lastClientPort, 0x10, true},
		{firstClientPort, 2, false}, {firstClientPort, 6, false}, {3389, 0x10, false}, {7662, 0x10, false},
	} {
		packet[33] = tc.flags
		binary.BigEndian.PutUint16(packet[22:], tc.port)
		if p.permits(viewer, packet) != tc.allow {
			t.Fatalf("invalid response decision for port=%d flags=%d", tc.port, tc.flags)
		}
	}
	binary.BigEndian.PutUint16(packet[22:], firstClientPort)
	packet[6] = 0x20
	if p.permits(viewer, packet) {
		t.Fatal("IP fragment admitted")
	}
	packet[6] = 0
	if p.permits(viewer, packet[:39]) || p.permits(host, packet) {
		t.Fatal("malformed IP packet admitted")
	}
	delete(p.rules, hubRule{viewer, host, 22, 6})
	if p.permits(viewer, packet) {
		t.Fatal("return traffic survived withdrawal")
	}
}

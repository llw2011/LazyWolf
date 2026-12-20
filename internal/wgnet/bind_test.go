package wgnet

import (
	"net"
	"net/netip"
	"sync"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// TestWireGuardConstantsMatch pins the local message constants to
// wireguard-go's, so a dependency change cannot silently skew the gate.
func TestWireGuardConstantsMatch(t *testing.T) {
	if wgHandshakeInitiation != device.MessageInitiationType ||
		wgTransportData != device.MessageTransportType ||
		wgInitiationSize != device.MessageInitiationSize ||
		wgMinTransportSize != device.MessageTransportSize {
		t.Fatal("WireGuard message constants differ from wireguard-go")
	}
}

// msg returns an n-byte datagram whose first byte is typ.
func msg(typ byte, n int) []byte {
	p := make([]byte, n)
	if n > 0 {
		p[0] = typ
	}
	return p
}

func TestTriggersEndpointCheck(t *testing.T) {
	for _, c := range []struct {
		p    []byte
		want bool
	}{
		{nil, false},
		{[]byte{}, false},
		{msg(1, 148), true},  // handshake initiation
		{msg(1, 147), false}, // initiation must be exactly 148 bytes
		{msg(1, 149), false},
		{msg(1, 4), false},
		{msg(1, 1), false},
		{msg(2, 92), false}, // handshake response
		{msg(3, 64), false}, // cookie reply
		{msg(4, 32), true},  // transport data: empty keepalive
		{msg(4, 1452), true},
		{msg(4, 31), false}, // shorter than header + tag
		{msg(4, 4), false},
		{[]byte{0}, false},
		{msg(5, 148), false},
		{msg(0xff, 148), false},
	} {
		if got := triggersEndpointCheck(c.p); got != c.want {
			t.Errorf("triggersEndpointCheck(%v) = %v", c.p, got)
		}
	}
}

// TestBindNewSourceOnlyForInitiationOrData drives the real receive path:
// junk, handshake responses and cookie replies from new addresses do not
// report the source. Transport data reports a source once. A handshake
// initiation reports it again, including from a source already seen.
func TestBindNewSourceOnlyForInitiationOrData(t *testing.T) {
	var mu sync.Mutex
	var got []netip.AddrPort
	b := &UDPBind{Addr: loopback, OnNewSource: func(ap netip.AddrPort) {
		mu.Lock()
		got = append(got, ap)
		mu.Unlock()
	}}
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	recv := fns[0]
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	newSock := func() (*net.UDPConn, netip.AddrPort) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c, c.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	// send writes one datagram and runs the receive function for it.
	send := func(c *net.UDPConn, p []byte) {
		t.Helper()
		if _, err := c.WriteToUDP(p, dst); err != nil {
			t.Fatal(err)
		}
		bufs := [][]byte{make([]byte, 2048)}
		sizes := make([]int, 1)
		eps := make([]conn.Endpoint, 1)
		if n, err := recv(bufs, sizes, eps); err != nil || n != 1 || sizes[0] != len(p) {
			t.Fatalf("receive: n=%d size=%d err=%v", n, sizes[0], err)
		}
	}
	reported := func() []netip.AddrPort {
		mu.Lock()
		defer mu.Unlock()
		return append([]netip.AddrPort(nil), got...)
	}

	junk, junkAP := newSock()
	for _, p := range [][]byte{{0}, msg(2, 92), msg(3, 64), {9, 9}, {0x45, 0, 0, 20},
		msg(1, 4), msg(1, 147), msg(1, 200), msg(4, 4), msg(4, 31)} {
		send(junk, p) // wrong type, or type 1/4 with an impossible size
	}
	if r := reported(); len(r) != 0 {
		t.Fatalf("non-trigger packets reported %v", r)
	}
	send(junk, msg(1, 148)) // same address, now a real-sized initiation
	send(junk, msg(1, 148)) // initiation again: reconnect from a known source
	send(junk, msg(4, 32))  // known source, transport data: not again
	roam, roamAP := newSock()
	send(roam, msg(4, 64))  // roaming peer: data from a new port
	send(roam, msg(1, 148)) // initiation from that new source
	if r := reported(); len(r) != 4 || r[0] != junkAP || r[1] != junkAP || r[2] != roamAP || r[3] != roamAP {
		t.Fatalf("reported %v, want [%v %v %v %v]", r, junkAP, junkAP, roamAP, roamAP)
	}
}

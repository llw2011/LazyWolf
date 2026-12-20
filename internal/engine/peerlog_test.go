package engine

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// waitLog waits (bounded) until the engine log contains want n times.
func waitLog(t *testing.T, r *rig, want string, n int, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if strings.Count(r.logs.text(), want) >= n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("log never had %d x %q; log:\n%s", n, want, r.logs.text())
}

func TestPeerEndpointVisibleAndLogged(t *testing.T) {
	r := newRig(t)
	c, err := r.dial(8080, 10*time.Second) // handshake
	if err != nil {
		t.Fatal(err)
	}
	if err := echoOnce(c, "hi"); err != nil {
		t.Fatal(err)
	}
	c.Close()

	// The bind saw a new source address and scheduled one check: the
	// first handshake is logged without anyone reading the status.
	const first = `engine: peer "laptop" (10.66.66.2) handshake from 127.0.0.1:`
	waitLog(t, r, first, 1, 5*time.Second)

	st := r.eng.Status()
	if len(st.Peers) != 1 {
		t.Fatalf("peers %+v", st.Peers)
	}
	ep := st.Peers[0].Endpoint
	if !ep.IsValid() || ep.Addr() != loopback || ep.Port() == 0 || ep.Port() == r.eng.ListenPort() {
		t.Fatalf("endpoint %v", ep)
	}
	if !strings.Contains(r.logs.text(), first+itoa(ep.Port())) {
		t.Fatalf("logged endpoint differs from status %v:\n%s", ep, r.logs.text())
	}
	r.eng.Status() // re-reads log nothing new
	if n := strings.Count(r.logs.text(), "handshake from"); n != 1 {
		t.Fatalf("handshake logged %d times", n)
	}

	// The client re-opens its socket on another port (like a phone that
	// toggles its tunnel or roams): the next packets come from a new
	// source address and the change is logged once.
	if err := r.client.IpcSet("listen_port=0\n"); err != nil {
		t.Fatal(err)
	}
	c, err = r.dial(8080, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoOnce(c, "again"); err != nil {
		t.Fatal(err)
	}
	c.Close()
	changed := `engine: peer "laptop" (10.66.66.2) endpoint changed ` + ep.String() + " -> 127.0.0.1:"
	waitLog(t, r, changed, 1, 5*time.Second)
	if ep2 := r.eng.Status().Peers[0].Endpoint; ep2 == ep || !strings.Contains(r.logs.text(), changed+itoa(ep2.Port())) {
		t.Fatalf("endpoint after rebind %v (before %v)", ep2, ep)
	}
	if n := strings.Count(r.logs.text(), "endpoint changed"); n != 1 {
		t.Fatalf("endpoint change logged %d times", n)
	}
}

func itoa(p uint16) string { return netip.AddrPortFrom(loopback, p).String()[len("127.0.0.1:"):] }

func TestObservePeersOncePerRunAndRateLimited(t *testing.T) {
	logs := &logSink{t: t}
	e := &Engine{cfg: Config{Logf: logs.logf}}
	hs := time.Now()
	a := netip.MustParseAddrPort("192.168.210.190:40000")
	b := netip.MustParseAddrPort("192.168.210.190:40001")
	c := netip.MustParseAddrPort("192.168.210.190:40002")
	p := PeerStatus{DeviceID: "d1", Name: "phone", TunnelIP: netip.MustParseAddr("10.66.66.3"), LastHandshake: hs, Endpoint: a}
	none := PeerStatus{DeviceID: "d2", Name: "never", TunnelIP: netip.MustParseAddr("10.66.66.4"), Endpoint: b} // no handshake
	if n := e.observePeers([]PeerStatus{p, none}); n != 1 {
		t.Fatalf("first read logged %d", n)
	}
	if n := e.observePeers([]PeerStatus{p, none}); n != 0 {
		t.Fatalf("same state logged %d", n)
	}
	p.Endpoint = b
	if n := e.observePeers([]PeerStatus{p}); n != 1 {
		t.Fatalf("change logged %d", n)
	}
	p.Endpoint = c // within the minute: not logged yet
	if n := e.observePeers([]PeerStatus{p}); n != 0 {
		t.Fatalf("second change within a minute logged %d", n)
	}
	want := []string{
		`engine: peer "phone" (10.66.66.3) handshake from 192.168.210.190:40000`,
		`engine: peer "phone" (10.66.66.3) endpoint changed 192.168.210.190:40000 -> 192.168.210.190:40001`,
	}
	if got := logs.text(); got != strings.Join(want, "\n") {
		t.Fatalf("log:\n%s", got)
	}
}

func TestRapidPortChangesNotifyPresenceWhileLoggingIsLimited(t *testing.T) {
	e := &Engine{}
	e.presence.init()
	defer e.presence.clear()
	updates, unsubscribe := e.SubscribePresence()
	defer unsubscribe()
	peer := PeerStatus{DeviceID: "d1"}
	observe := func(port uint16, wantLines int, wantUpdate bool) {
		t.Helper()
		peer.Endpoint = netip.AddrPortFrom(loopback, port)
		if lines := e.observePeers([]PeerStatus{peer}); lines != wantLines {
			t.Fatalf("port %d: logged %d lines, want %d", port, lines, wantLines)
		}
		select {
		case <-updates:
			if !wantUpdate {
				t.Fatalf("port %d: unexpected presence update", port)
			}
		default:
			if wantUpdate {
				t.Fatalf("port %d: missed presence update", port)
			}
		}
	}
	observe(40000, 0, false) // no authenticated handshake yet
	peer.LastHandshake = time.Now()
	observe(40000, 1, true)
	observe(40001, 1, true)
	observe(40002, 0, true)  // log limited, peer still online
	observe(40002, 0, false) // rereading the same endpoint must not wake the catalog
	observe(40001, 0, true)  // returning to the last logged port is a real change
}

func TestUnusedVIPRefusedAndLogged(t *testing.T) {
	r := newRig(t)
	if _, err := r.dial(8080, 10*time.Second); err != nil { // handshake first
		t.Fatal(err)
	}
	unused := netip.MustParseAddr("10.66.67.200")
	for _, port := range []uint16{80, 81, 22} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		start := time.Now()
		c, err := r.tnet.DialContext(ctx, "tcp", netip.AddrPortFrom(unused, port).String())
		cancel()
		if err == nil {
			c.Close()
			t.Fatalf("dial %v:%d succeeded", unused, port)
		}
		if !strings.Contains(err.Error(), "refused") || time.Since(start) > 3*time.Second {
			t.Fatalf("dial %v:%d: %v after %v (want a quick RST)", unused, port, err, time.Since(start))
		}
	}
	line := `engine: denied tcp "laptop" (10.66.66.2) -> 10.66.67.200:80: ` + denyNoAddress
	if got := r.logs.text(); strings.Count(got, line) != 1 || strings.Count(got, denyNoAddress) != 1 {
		t.Fatalf("want one rate-limited line %q; log:\n%s", line, got)
	}
}

func TestAcceptInbound(t *testing.T) {
	r := newRig(t)
	tcp, udp, icmp := uint8(header.TCPProtocolNumber), uint8(header.UDPProtocolNumber), uint8(header.ICMPv4ProtocolNumber)
	for _, c := range []struct {
		dst   string
		proto uint8
		want  bool
	}{
		{"10.66.66.1", icmp, true}, // server: ping, DNS
		{"10.66.66.1", udp, true},
		{"10.66.67.1", icmp, true}, // configured VIP
		{"10.66.67.200", tcp, true},
		{"10.66.67.200", udp, true},
		{"10.66.67.200", icmp, false}, // unused VIP: no ping reply
		{"10.66.66.2", tcp, false},    // another device
		{"192.168.210.1", tcp, false}, // LAN address routed into the tunnel
		{"8.8.8.8", icmp, false},
	} {
		if got := r.eng.acceptInbound(netip.MustParseAddr(c.dst), c.proto); got != c.want {
			t.Errorf("acceptInbound(%s, %d) = %v", c.dst, c.proto, got)
		}
	}
}

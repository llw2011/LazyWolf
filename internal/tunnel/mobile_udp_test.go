package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"lazywolf/internal/keys"
)

func mobileHarness(t *testing.T) (*mobileTransport, *fakeClock, *PushNet) {
	h := newHarness(t, "a:1")
	c := &Tunnel{ep: h.m, connected: true, logf: func(string, ...any) {}}
	n := NewPushNet([]netip.Addr{netip.MustParseAddr("192.0.2.1")})
	m := newMobileTransport(c, n, nil)
	c.mobile = m
	stop, err := n.Watch(m.network)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(); m.close() })
	return m, h.clk, n
}

func TestMobileUDPNetworkTransition(t *testing.T) {
	m, clock, n := mobileHarness(t)
	var opens, probes int
	m.reopen = func() error { opens++; return nil }
	m.probe = func() { probes++ }
	original, _ := n.Addrs()
	n.Set(original)
	clock.Advance(time.Second)
	if !m.t.Connected() || opens != 0 {
		t.Fatal("DNS-only event reset UDP")
	}
	n.Set(nil)
	if m.t.Connected() || !m.t.State().NoNetwork {
		t.Fatal("retained old handshake")
	}
	m.t.observe(wgFmtHandshakeResponse)
	if m.t.Connected() {
		t.Fatal("accepted stale response before reopening")
	}
	n.Set(original)
	if m.t.State().NoNetwork || m.t.State().Connected {
		t.Fatal("restored network must await a new handshake")
	}
	clock.Advance(time.Second)
	if opens != 1 || probes != 1 || m.t.Connected() {
		t.Fatal("missing same-IP recovery")
	}
	clock.Advance(6 * time.Second)
	if probes != 2 {
		t.Fatal("missing cooldown probe")
	}
	clock.Advance(time.Minute)
	if probes != 2 {
		t.Fatal("unbounded probing")
	}
	n.Set([]netip.Addr{netip.MustParseAddr("192.0.2.2")})
	clock.Advance(time.Second)
	m.t.observe(wgFmtHandshakeResponse)
	clock.Advance(6 * time.Second)
	if opens != 2 || probes != 3 || !m.t.Connected() {
		t.Fatal("fresh handshake did not cancel probe")
	}
}

func TestMobileUDPBoundedRetryAndClose(t *testing.T) {
	m, clock, n := mobileHarness(t)
	var opens, probes int
	m.reopen = func() error {
		opens++
		if opens < 3 {
			return errors.New("temporary")
		}
		return nil
	}
	m.probe = func() { probes++ }
	n.Set([]netip.Addr{netip.MustParseAddr("192.0.2.4")})
	clock.Advance(time.Second)
	clock.Advance(time.Second)
	clock.Advance(2 * time.Second)
	if opens != 3 || probes != 1 {
		t.Fatal("failed to recover bind")
	}
	n.Set(nil)
	clock.Advance(6 * time.Second)
	if probes != 1 {
		t.Fatal("probe survived loss")
	}
	n.Set([]netip.Addr{netip.MustParseAddr("192.0.2.5")})
	m.close()
	clock.Advance(time.Minute)
	if probes != 1 || opens != 3 {
		t.Fatal("reopened after close")
	}
}

func TestMobileUDPFailureDoesNotLoop(t *testing.T) {
	m, clock, n := mobileHarness(t)
	opens := 0
	m.reopen = func() error { opens++; return errors.New("unavailable") }
	m.probe = func() { t.Fatal("handshake on unavailable bind") }
	n.Set([]netip.Addr{netip.MustParseAddr("192.0.2.8")})
	for range 5 {
		clock.Advance(5 * time.Second)
	}
	if opens != 3 || clock.pending() != 0 || m.t.Connected() {
		t.Fatal("unbounded reopen attempts")
	}
	same, _ := n.Addrs()
	probes := 0
	m.reopen = func() error {
		opens++
		n.Set(same) // a second event during the open cannot queue another one
		return nil
	}
	m.probe = func() { probes++ }
	n.Set(same)
	n.Set(same)
	clock.Advance(time.Second)
	m.t.observe(wgFmtHandshakeResponse)
	n.Set(same)
	clock.Advance(time.Minute)
	if opens != 4 || probes != 1 || !m.t.Connected() || clock.pending() != 0 {
		t.Fatal("a new network event must resume exhausted recovery exactly once")
	}
}

type mobileTestBind struct {
	conn.Bind
	opens atomic.Int32
}

func (*mobileTestBind) ProtectedUDPListen() {}
func (b *mobileTestBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.opens.Add(1)
	return b.Bind.Open(port)
}

func TestMobileUDPReopensOriginalBindOnlyOnDirectTransport(t *testing.T) {
	for _, tc := range []struct {
		name  string
		optIn bool
		path  string
		want  int32
	}{
		{"mobile", true, "", 2},
		{"direct", true, PathForceDirect, 2},
		{"desktop", false, "", 1},
		{"relay TLS", true, PathForceRelayTLS, 1},
		{"relay UDP", true, PathForceRelayUDP, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := testSilentUDPEndpoint(t)
			private, _ := keys.NewPrivateKey()
			server, _ := keys.NewPrivateKey()
			public, _ := server.PublicKey()
			clock := newFakeClock()
			bind := &mobileTestBind{Bind: loopbackBind()}
			addr := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
			n := NewPushNet(addr)
			tn, err := Start(context.Background(), Config{
				PrivateKey: &private, ServerPublicKey: public, Endpoints: []string{"a:1"},
				TUN: newFakeTUN(), Bind: bind, Clock: clock, Net: n, RefreshMobileUDP: tc.optIn,
				PathForce: tc.path, Resolve: func(context.Context, string) (netip.AddrPort, error) { return endpoint, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer tn.Close()
			n.Set(addr)
			clock.Advance(time.Second)
			if bind.opens.Load() != 1 {
				t.Fatal("same IP reopened bind")
			}
			n.Set(nil)
			n.Set(addr)
			clock.Advance(500 * time.Millisecond)
			if got := bind.opens.Load(); got != tc.want {
				t.Fatalf("open count %d, want %d", got, tc.want)
			}
		})
	}
}

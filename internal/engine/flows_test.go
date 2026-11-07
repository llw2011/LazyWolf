package engine

import (
	"net/netip"
	"sync/atomic"
	"testing"

	"lazywolf/internal/store"
)

func TestFlowTableKillOnRevoke(t *testing.T) {
	f := testSnapshotSource(t)
	v := f.EngineView()
	s := buildSnapshot(&v, srv, allLocal)
	tbl := newFlowTable()
	src := netip.MustParseAddr("10.66.66.2")

	var closedRDP, closedUDP, closedDNS atomic.Int32
	rdp := &flow{dev: "a", svc: "rdp", proto: store.TCP, src: src, dst: vip1, port: 3389, closeFn: func() { closedRDP.Add(1) }}
	udp := &flow{dev: "a", svc: "dnsish", proto: store.UDP, src: src, dst: vip2, port: 53, closeFn: func() { closedUDP.Add(1) }}
	dns := &flow{dev: "a", svc: "", proto: store.UDP, src: src, dst: srv, port: 53, closeFn: func() { closedDNS.Add(1) }}
	for _, fl := range []*flow{rdp, udp} {
		fl.dial = s.authorize(fl.src, fl.dst, fl.port, fl.proto).svc.dial
	}
	for _, fl := range []*flow{rdp, udp, dns} {
		if !fl.stillAllowed(s) {
			t.Fatalf("flow %s not allowed initially", fl.svc)
		}
		tbl.add(fl, 0)
	}
	if tbl.count("a") != 3 || tbl.count("") != 3 {
		t.Fatalf("count = %d", tbl.count("a"))
	}

	// Removing one grant kills only that flow.
	f.revokeGrant("a", "dnsish")
	v = f.EngineView()
	s = buildSnapshot(&v, srv, allLocal)
	killed := tbl.killWhere(func(fl *flow) bool { return !fl.stillAllowed(s) })
	if len(killed) != 1 || killed[0] != udp || closedUDP.Load() != 1 || closedRDP.Load() != 0 || closedDNS.Load() != 0 {
		t.Fatalf("after grant removal killed=%d udp=%d rdp=%d dns=%d", len(killed), closedUDP.Load(), closedRDP.Load(), closedDNS.Load())
	}
	if tbl.count("a") != 2 {
		t.Fatalf("killed flow still counted")
	}
	tbl.remove(udp)

	// Revoking the device kills the rest, including DNS.
	f.setStatus("a", store.StatusRevoked)
	v = f.EngineView()
	s = buildSnapshot(&v, srv, allLocal)
	killed = tbl.killWhere(func(fl *flow) bool { return !fl.stillAllowed(s) })
	if len(killed) != 2 || closedRDP.Load() != 1 || closedDNS.Load() != 1 {
		t.Fatalf("after revoke killed=%d", len(killed))
	}
	// kill is idempotent.
	rdp.kill()
	if closedRDP.Load() != 1 {
		t.Fatal("closeFn ran twice")
	}
	tbl.remove(rdp)
	tbl.remove(dns)
	tbl.remove(dns) // double remove is harmless
	if tbl.count("") != 0 {
		t.Fatal("table not empty")
	}

	// Closed table refuses new flows; wait returns.
	tbl.closeAll()
	tbl.wait()
	if tbl.add(&flow{dev: "x", closeFn: func() {}}, 0) != addClosed {
		t.Fatal("add after closeAll succeeded")
	}
}

func TestFlowTableKillDevice(t *testing.T) {
	tbl := newFlowTable()
	var n atomic.Int32
	for _, d := range []string{"a", "a", "b"} {
		tbl.add(&flow{dev: d, closeFn: func() { n.Add(1) }}, 0)
	}
	if got := len(tbl.killDevice("a")); got != 2 || n.Load() != 2 {
		t.Fatalf("killDevice killed %d", got)
	}
}

func TestFlowTableCapPerDevice(t *testing.T) {
	tbl := newFlowTable()
	mk := func(dev string) *flow { return &flow{dev: dev, closeFn: func() {}} }
	a1, a2 := mk("a"), mk("a")
	for _, f := range []*flow{a1, a2} {
		if tbl.add(f, 2) != added {
			t.Fatal("add under the cap refused")
		}
	}
	if tbl.add(mk("a"), 2) != addFull {
		t.Fatal("third flow of device a accepted with cap 2")
	}
	if tbl.add(mk("b"), 2) != added {
		t.Fatal("cap of device a limited device b")
	}
	tbl.remove(a1)
	if tbl.add(mk("a"), 2) != added {
		t.Fatal("add after a flow ended refused")
	}
}

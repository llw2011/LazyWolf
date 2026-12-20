package engine

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"testing"

	"lazywolf/internal/store"
)

func secretForms(k []byte) []string {
	return []string{hex.EncodeToString(k), base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(k)[:20]}
}

var (
	vip1 = netip.MustParseAddr("10.66.67.1")
	vip2 = netip.MustParseAddr("10.66.67.2")
	srv  = netip.MustParseAddr("10.66.66.1")
)

func allLocal(host string) bool { return host == "127.0.0.1" || host == "localhost" }

func testSnapshotSource(t *testing.T) *fakeSource {
	f := newFakeSource()
	_, pa := mustKeyPair(t)
	_, pb := mustKeyPair(t)
	_, pc := mustKeyPair(t)
	f.addDevice("a", "alice", "10.66.66.2", pa, mustPSK(t), store.StatusActive)
	f.addDevice("b", "bob", "10.66.66.3", pb, mustPSK(t), store.StatusRevoked)
	f.addDevice("p", "pending", "10.66.66.4", pc, mustPSK(t), store.StatusPending)
	f.setStatus("b", store.StatusRevoked)
	f.addService(store.Service{ID: "rdp", Name: "RDP", VirtualIP: vip1, Port: 3389, Proto: store.TCP, TargetHost: "localhost", TargetPort: 3389})
	f.addService(store.Service{ID: "nas", Name: "NAS", VirtualIP: vip2, Port: 445, Proto: store.TCP, TargetHost: "192.168.1.20", TargetPort: 445})
	f.addService(store.Service{ID: "dnsish", Name: "U", VirtualIP: vip2, Port: 53, Proto: store.UDP, TargetHost: "192.168.1.1", TargetPort: 53})
	f.addService(store.Service{ID: "syslog", Name: "Syslog", VirtualIP: vip2, Port: 514, Proto: store.UDP, TargetHost: "192.168.1.1", TargetPort: 514})
	f.grant("a", "rdp")
	f.grant("a", "dnsish")
	f.grant("b", "rdp")
	f.grant("p", "rdp")
	return f
}

func TestBrowserGrantCannotForwardRawTCP(t *testing.T) {
	f := testSnapshotSource(t)
	f.addService(store.Service{ID: "window", Name: "home", Kind: store.KindBrowser, VirtualIP: vip2, Port: 80, Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: 8080})
	f.grant("a", "window")
	v := f.EngineView()
	defer v.Wipe()
	s := buildSnapshot(&v, srv, allLocal)
	if s.authorize(netip.MustParseAddr("10.66.66.2"), vip2, 80, store.TCP).reason != denyNoService || s.serviceIDs["window"] {
		t.Fatal("browser-only grant published raw TCP")
	}
}

func TestSnapshotAuthorize(t *testing.T) {
	f := testSnapshotSource(t)
	v := f.EngineView()
	s := buildSnapshot(&v, srv, allLocal)
	a := netip.MustParseAddr

	cases := []struct {
		name  string
		src   netip.Addr
		dst   netip.Addr
		port  uint16
		proto store.Proto
		want  string
	}{
		{"allowed", a("10.66.66.2"), vip1, 3389, store.TCP, ""},
		{"allowed udp", a("10.66.66.2"), vip2, 53, store.UDP, ""},
		{"mapped v4 source", a("::ffff:10.66.66.2"), vip1, 3389, store.TCP, ""},
		{"unknown source", a("10.66.66.99"), vip1, 3389, store.TCP, denyUnknownSource},
		{"revoked", a("10.66.66.3"), vip1, 3389, store.TCP, denyUnknownSource},
		{"pending", a("10.66.66.4"), vip1, 3389, store.TCP, denyUnknownSource},
		{"wrong port", a("10.66.66.2"), vip1, 3390, store.TCP, denyNoService},
		{"wrong proto", a("10.66.66.2"), vip1, 3389, store.UDP, denyNoService},
		{"wrong vip", a("10.66.66.2"), vip2, 3389, store.TCP, denyNoService},
		{"not granted", a("10.66.66.2"), vip2, 445, store.TCP, denyNotGranted},
		{"not granted udp", a("10.66.66.2"), vip2, 514, store.UDP, denyNotGranted},
		{"udp service, tcp asked", a("10.66.66.2"), vip2, 53, store.TCP, denyNoService},
		{"server ip is not a service", a("10.66.66.2"), srv, 3389, store.TCP, denyNoService},
	}
	for _, c := range cases {
		d := s.authorize(c.src, c.dst, c.port, c.proto)
		if d.reason != c.want {
			t.Errorf("%s: reason = %q, want %q", c.name, d.reason, c.want)
		}
	}

	if got := len(s.devices); got != 1 {
		t.Errorf("peers in snapshot = %d, want 1 (only the active device)", got)
	}
	// Service existence is independent of grants: an ungranted but retained
	// service must keep its strict limiter cooldown until actually deleted.
	for _, id := range []string{"rdp", "nas", "dnsish", "syslog"} {
		if !s.serviceIDs[id] {
			t.Errorf("service ID index omitted %q", id)
		}
	}
	if s.serviceIDs["missing"] || len(s.serviceIDs) != 4 {
		t.Errorf("unexpected service ID index: %v", s.serviceIDs)
	}
	d := s.authorize(a("10.66.66.2"), vip1, 3389, store.TCP)
	if d.svc.dial != "127.0.0.1:3389" || !d.svc.local {
		t.Errorf("local target: dial=%q local=%v, want 127.0.0.1:3389 local", d.svc.dial, d.svc.local)
	}
	d = s.authorize(a("10.66.66.2"), vip2, 53, store.UDP)
	if d.svc.dial != "192.168.1.1:53" || d.svc.local {
		t.Errorf("LAN target: dial=%q local=%v", d.svc.dial, d.svc.local)
	}
	if !s.vips[vip1] || !s.vips[vip2] || len(s.vips) != 2 {
		t.Errorf("vips = %v", s.vips)
	}
}

func TestSnapshotLocalFallback(t *testing.T) {
	f := newFakeSource()
	add := func(id, host string) {
		f.addService(store.Service{ID: id, Name: id, VirtualIP: vip1, Port: uint16(1000 + len(f.v.Services)), Proto: store.TCP, TargetHost: host, TargetPort: 3389})
	}
	add("lo", "127.0.0.1")
	add("name", "localhost")
	add("any", "0.0.0.0")
	add("lan", "192.168.210.248")
	add("lo2", "127.0.0.2")
	add("remote", "192.168.210.5")
	isLocal := func(h string) bool { return h != "192.168.210.5" }
	v := f.EngineView()
	s := buildSnapshot(&v, srv, isLocal)
	want := map[string]string{"lo": "", "name": "", "any": "", "lan": "192.168.210.248:3389", "lo2": "127.0.0.2:3389", "remote": ""}
	for _, e := range s.services {
		if e.fallback != want[e.id] {
			t.Errorf("%s: fallback %q, want %q", e.id, e.fallback, want[e.id])
		}
		if e.id != "remote" && (e.dial != "127.0.0.1:3389" || !e.local) {
			t.Errorf("%s: dial %q local %v", e.id, e.dial, e.local)
		}
		if e.id == "remote" && (e.dial != "192.168.210.5:3389" || e.local) {
			t.Errorf("remote: dial %q local %v", e.dial, e.local)
		}
	}
}

// strict (login-type) is decided by login_protect, else by the TARGET port
// of a local target; the exposed port never counts.
func TestSnapshotStrictLoginServices(t *testing.T) {
	cases := []struct {
		id      string
		host    string
		vipPort uint16
		tgtPort uint16
		protect *bool
		strict  bool
	}{
		{"ssh", "127.0.0.1", 22, 22, nil, true},
		{"rdp", "localhost", 3389, 3389, nil, true},
		{"vnc", "192.168.210.248", 5900, 5900, nil, true}, // this host's LAN IP is local
		{"winrm", "127.0.0.1", 5985, 5985, nil, true},
		{"winrms", "127.0.0.1", 5986, 5986, nil, true},
		{"web", "127.0.0.1", 7862, 7862, nil, false},
		{"vip13389-to-3389", "127.0.0.1", 13389, 3389, nil, true},
		{"vip3389-to-7862", "127.0.0.1", 3389, 7862, nil, false},
		{"remote-rdp", "192.168.210.5", 3389, 3389, nil, false},
		{"remote-rdp-true", "192.168.210.5", 3389, 3389, store.Bool(true), true},
		{"web-true", "127.0.0.1", 7862, 7862, store.Bool(true), true},
		{"ssh-false", "127.0.0.1", 22, 22, store.Bool(false), false},
	}
	f := newFakeSource()
	for i, c := range cases {
		f.addService(store.Service{ID: c.id, Name: c.id, VirtualIP: netip.AddrFrom4([4]byte{10, 66, 67, byte(10 + i)}), Port: c.vipPort,
			Proto: store.TCP, TargetHost: c.host, TargetPort: c.tgtPort, LoginProtect: c.protect})
	}
	v := f.EngineView()
	s := buildSnapshot(&v, srv, func(h string) bool { return h != "192.168.210.5" })
	got := map[string]bool{}
	for _, e := range s.services {
		got[e.id] = e.strict
	}
	for _, c := range cases {
		if strict, ok := got[c.id]; !ok || strict != c.strict {
			t.Errorf("%s: strict=%v (present %v), want %v", c.id, strict, ok, c.strict)
		}
	}
}

func TestSnapshotActiveWithoutPSKIsNotAPeer(t *testing.T) {
	f := testSnapshotSource(t)
	f.update(func(v *store.EngineView) { delete(v.PSKs, "a") })
	v := f.EngineView()
	s := buildSnapshot(&v, srv, allLocal)
	if d := s.authorize(netip.MustParseAddr("10.66.66.2"), vip1, 3389, store.TCP); d.ok() {
		t.Fatal("device without PSK authorized")
	}
}

func TestLocalDetector(t *testing.T) {
	isLocal := localDetector()
	for _, h := range []string{"localhost", "LOCALHOST.", "127.0.0.1", "127.5.5.5", "::1", "0.0.0.0"} {
		if !isLocal(h) {
			t.Errorf("isLocal(%q) = false", h)
		}
	}
	for _, h := range []string{"192.0.2.55", "example.invalid", "10.66.67.1"} {
		if isLocal(h) {
			t.Errorf("isLocal(%q) = true", h)
		}
	}
}

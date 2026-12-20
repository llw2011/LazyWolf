package client

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
)

func launchFixture(t *testing.T) (*Tunnel, devicecatalog.Reply) {
	t.Helper()
	r := devicecatalog.Reply{
		Format: devicecatalog.Format, ConnectPath: "enhanced", DeviceCIDR: "10.42.0.0/24",
		Peers: []devicecatalog.Peer{
			{ID: "dev_1234567890abcdef", Name: "Phone", PublicKey: keys.PublicKey{2}.String(), TunnelIP: "10.42.0.9"},
			{ID: "dev_abcdef1234567890", Name: "Office", PublicKey: keys.PublicKey{3}.String(), TunnelIP: "10.42.0.7"},
		},
		Services: []devicecatalog.Service{
			{ID: "svc_1234567890abcdee", Name: "Office", VirtualIP: "10.66.67.5", Port: 3389, Proto: "tcp"},
			{ID: "svc_1234567890abcdef", Name: "Terminal", VirtualIP: "10.66.67.10", Port: 22, Proto: "tcp"},
			{ID: "svc_abcdef1234567890", Name: "Gallery", VirtualIP: "10.66.67.8", Port: 80, Proto: "tcp"},
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	tun := &Tunnel{ctx: ctx, cancel: cancel, opt: RunOptions{Enhanced: true, launchCatalog: &r},
		self: netip.MustParseAddr("10.42.0.2"), profile: &Profile{
			CatalogVersion: 1, Address: netip.MustParsePrefix("10.42.0.2/32"),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix(r.DeviceCIDR), netip.MustParsePrefix("10.66.67.0/24")}},
		status: &statusWriter{paused: true},
	}
	t.Cleanup(func() { _ = tun.Close() })
	return tun, r
}

func TestDashboardIsNeverAListenerOrAnInteractiveWindow(t *testing.T) {
	tun, r := launchFixture(t)
	r.Peers = nil
	r.Services = r.Services[2:]
	r.Services[0].Browser = true
	tun.opt.windowToken = func(string) ([32]byte, error) { return [32]byte{}, nil }
	tun.syncLaunch(r)
	if len(tun.launch.rows) != 1 || tun.launch.rows[0].window == nil {
		t.Fatal("missing window")
	}
	old := tun.launch.rows[0]
	r.Services[0].Dashboard = true
	tun.syncLaunch(r)
	fw, rows := tun.desktopStats()
	if len(fw) != 0 || len(rows) != 1 || rows[0].Kind != "dashboard" || rows[0].Protocol != "window" ||
		rows[0].LocalAddress != "" || rows[0].ID == old.service.ID || old.window.Err() == nil {
		t.Fatal("dashboard reused an interactive lease or opened a listener")
	}
	grant := tun.launch.rows[0]
	if grant.window == nil || grant.window.Err() != nil {
		t.Fatal("dashboard has no active lease")
	}
	r.Services = []devicecatalog.Service{}
	tun.syncLaunch(r)
	if grant.window.Err() == nil {
		t.Fatal("revoked dashboard retained its active lease")
	}
	// The lower-level service path must reject inputs even from an old UI.
	w := linkedWindow{dashboard: true, size: devicecatalog.WindowSize{Width: 720, Height: 480}}
	for _, in := range []string{`{"kind":"tap","x":0,"y":0}`, `{"kind":"text","text":"test"}`, `{"kind":"backspace"}`, `{"kind":"scroll"}`} {
		if err := w.WriteMessage([]byte(in)); err != devicecatalog.ErrInvalidWindowInput {
			t.Fatal("accepted non-scroll dashboard input")
		}
	}
}

func TestDesktopLaunchReplacesOldPurposeEvenWithSameApp(t *testing.T) {
	tun, r := launchFixture(t)
	r.Peers = nil
	r.Services = r.Services[:1]
	tun.syncLaunch(r)
	_, rows := tun.desktopStats()
	if len(rows) != 1 {
		t.Fatal("missing legacy application")
	}
	r.Purpose = devicecatalog.PurposeLegacy
	tun.syncLaunch(r)
	if _, next := tun.desktopStats(); !slices.Equal(rows, next) {
		t.Fatal("legacy server upgrade disturbed the existing listener")
	}
	for _, purpose := range []string{devicecatalog.PurposeHome, devicecatalog.PurposeOffice, devicecatalog.PurposeHome} {
		old := tun.launch.rows[0].fw.lifetime
		r.Purpose = purpose
		tun.syncLaunch(r)
		_, next := tun.desktopStats()
		if len(next) != 1 || next[0].ID == rows[0].ID || old.Err() == nil {
			t.Fatalf("approval for %s kept the previous application session", purpose)
		}
		rows = next
	}
}

func TestDesktopLaunchReconcile(t *testing.T) {
	tun, r := launchFixture(t)
	fixed, err := tun.bindForward(Forward{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:0"), Target: netip.MustParseAddrPort("10.66.67.10:22")}, false)
	if err != nil {
		t.Fatal(err)
	}
	tun.fwds = []*forwarder{fixed}
	tun.syncLaunch(r)
	fs, rows := tun.desktopStats()
	if len(fs) != 3 || len(rows) != 3 || rows[0].Name != "Office" || rows[0].Kind != "rdp" || rows[1].LocalAddress != fixed.Listen.String() ||
		rows[1].Kind != "ssh" || rows[2].Kind != "http" || !tun.launch.rows[2].fw.http {
		t.Fatalf("incorrect actions %+v", rows)
	}
	for _, row := range rows {
		addr, err := netip.ParseAddrPort(row.LocalAddress)
		if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 || len(row.ID) != 32 {
			t.Fatalf("unsafe row %+v", row)
		}
	}
	old := tun.launch.rows[0].fw.lifetime
	r.Peers[0].Endpoints = []string{"192.0.2.1:40001"}
	tun.syncLaunch(r)
	if _, next := tun.desktopStats(); !slices.Equal(rows, next) || old.Err() != nil {
		t.Fatal("endpoint update replaced a working desktop")
	}
	r.Services[0].Name = "Music"
	tun.syncLaunch(r)
	if _, next := tun.desktopStats(); next[0].Name != "Music" || next[0].LocalAddress != rows[0].LocalAddress {
		t.Fatal("rename disrupted the listener")
	}
	r.Services[0].ID = "svc_1234567890abcded"
	tun.syncLaunch(r)
	if _, next := tun.desktopStats(); next[0].ID == rows[0].ID || old.Err() == nil {
		t.Fatal("stale application survived identity change")
	}
	tun.syncLaunch(devicecatalog.Reply{})
	if fs, rows := tun.desktopStats(); len(rows) != 0 || len(fs) != 1 || fs[0].Listen != fixed.Listen.String() {
		t.Fatal("revoke did not preserve only the explicit listener")
	}
	for i, row := range rows {
		if i == 1 {
			continue
		}
		c, err := net.DialTimeout("tcp4", row.LocalAddress, time.Second)
		if err == nil {
			c.Close()
			t.Fatal("stale listener accepted after revocation")
		}
	}
	if err := tun.Close(); err != nil {
		t.Fatal(err)
	}
	tun.syncLaunch(r)
	if _, rows := tun.desktopStats(); len(rows) != 0 {
		t.Fatal("push after close started listeners")
	}
}

func TestDesktopLaunchNeverInfersApplicationsFromPeers(t *testing.T) {
	tun, r := launchFixture(t)
	tun.opt.EnableCatalogServices(r)
	if tun.opt.launchCatalog == nil || !tun.opt.Enhanced {
		t.Fatal("desktop did not enable live app changes alongside enhanced transport")
	}
	tun.syncLaunch(*tun.opt.launchCatalog)
	fs, rows := tun.desktopStats()
	if len(rows) != len(r.Services) || len(fs) != len(rows) || fs[0].Target != "10.66.67.5:3389" {
		t.Fatalf("expected only granted services, got %+v", fs)
	}
	r.Services = []devicecatalog.Service{}
	tun.syncLaunch(r)
	if fs, rows := tun.desktopStats(); len(fs) != 0 || len(rows) != 0 {
		t.Fatal("a peer without any grants became a shortcut or listener")
	}
	r.Services = tun.opt.launchCatalog.Services[:1]
	r.Peers = nil
	r.ConnectPath = "direct"
	r.DeviceCIDR = ""
	tun.opt.Enhanced = false
	tun.syncLaunch(r)
	if _, rows := tun.desktopStats(); len(rows) != 1 || rows[0].Kind != "rdp" || rows[0].Name != "Office" {
		t.Fatal("direct mode dropped an explicit grant")
	}
}

func TestDesktopLaunchSkipsUnsafeNames(t *testing.T) {
	tun, r := launchFixture(t)
	r.Services[0].Name = "remote\u202e"
	r.Services[2].Name = "relay://example"
	tun.syncLaunch(r)
	if _, rows := tun.desktopStats(); len(rows) != 1 || rows[0].Name != "Terminal" {
		t.Fatal("invalid names suppressed good rows or escaped")
	}
	r.Services[1].Proto = "udp"
	tun.syncLaunch(r)
	if _, rows := tun.desktopStats(); len(rows) != 1 || rows[0].Kind != "udp" {
		t.Fatal("protocol switch failed")
	}
	tun.syncLaunch(devicecatalog.Reply{})
}

func TestDesktopLaunchKeepsHTTPIsolation(t *testing.T) {
	tun, r := launchFixture(t)
	fixed, err := tun.bindForward(Forward{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:0"), Target: netip.MustParseAddrPort("10.66.67.8:80")}, false)
	if err != nil {
		t.Fatal(err)
	}
	tun.fwds = []*forwarder{fixed}
	tun.syncLaunch(r)
	_, rows := tun.desktopStats()
	if len(rows) != 3 || rows[2].LocalAddress == fixed.Listen.String() || !tun.launch.rows[2].fw.http {
		t.Fatal("raw HTTP listener used for browser grant")
	}
}

func TestListedForwardsRejectSavedPeerAndWrongProtocol(t *testing.T) {
	_, catalog := launchFixture(t)
	allowed := mustForward(t, "11001=10.66.67.5:3389")
	legacy := mustForward(t, "11002=10.42.0.7:3389")
	wrong := mustForward(t, "udp:11003=10.66.67.5:3389")
	other := mustForward(t, "11004=10.66.67.5:22")
	saved := []Forward{legacy, wrong, allowed, other}
	if got := listedForwards(saved, catalog); !slices.Equal(got, []Forward{allowed}) || saved[0] != legacy {
		t.Fatal("unexpected listener set or mutated source profile")
	}
	if got := listedForwards(saved, devicecatalog.Reply{}); len(got) != 0 {
		t.Fatal("unavailable catalog activated a static listener")
	}
}

func TestDesktopCatalogRefreshCannotUndoPushOrReopenClosedTunnel(t *testing.T) {
	tun, r := launchFixture(t)
	r.Services = r.Services[:1]
	tun.syncLaunch(r)
	_, first := tun.desktopStats()
	tun.CatalogReceiver()(r)
	if _, same := tun.desktopStats(); len(first) != 1 || !slices.Equal(first, same) {
		t.Fatal("checking unchanged access replaced a live listener")
	}
	empty := r
	empty.Services = []devicecatalog.Service{}
	late := tun.CatalogReceiver()
	tun.syncLaunch(empty)
	late(r)
	if _, rows := tun.desktopStats(); len(rows) != 0 {
		t.Fatal("older read restored a grant removed by push")
	}
	tun.CatalogReceiver()(r)
	if _, rows := tun.desktopStats(); len(rows) != 1 {
		t.Fatal("fresh read did not recover a missed grant")
	}
	old, current := tun.CatalogReceiver(), tun.CatalogReceiver()
	old(empty)
	if _, rows := tun.desktopStats(); len(rows) != 1 {
		t.Fatal("superseded check removed a current grant")
	}
	current(empty)
	if _, rows := tun.desktopStats(); len(rows) != 0 {
		t.Fatal("missed removal was not reconciled")
	}
	late = tun.CatalogReceiver()
	tun.Close()
	late(r)
	if _, rows := tun.desktopStats(); len(rows) != 0 {
		t.Fatal("retired tunnel accepted a late snapshot")
	}
}

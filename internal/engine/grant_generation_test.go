package engine

import (
	"maps"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

// Exercise real store commits and Engine.Sync with no sockets. Deliberately
// skip the intermediate Sync, as can happen when two callbacks race.
func TestVIPFlowsDoNotInheritReissuedGrants(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	settings := st.Settings()
	settings.ConnectPath = store.ConnectPathEnhanced
	if err := st.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	device := func(name string) store.Device {
		t.Helper()
		d, err := st.AddDeviceForPurpose(name, "office")
		if err != nil {
			t.Fatal(err)
		}
		priv, pub := mustKeyPair(t)
		defer priv.Zero()
		if err := st.ActivateDevice(d.ID, pub.String()); err != nil {
			t.Fatal(err)
		}
		return d
	}
	host, viewer, other := device("host"), device("viewer"), device("other")
	end := st.BeginAppSession(host.ID)
	t.Cleanup(end)
	share := func(sv store.Service, provider string) store.Service {
		t.Helper()
		app, err := st.AddServiceWithGrants(sv, provider, []string{viewer.ID, other.ID})
		if err != nil {
			t.Fatal(err)
		}
		return app
	}
	web := share(store.Service{Name: "web", Proto: store.TCP, Port: 80, TargetPort: 80, HTTPCompat: true}, host.ID)
	shell := share(store.Service{Name: "shell", Proto: store.TCP, Port: 22, TargetPort: 22, LoginProtect: store.Bool(true)}, host.ID)
	udp := share(store.Service{Name: "local", Proto: store.UDP, Port: 1234, TargetHost: "127.0.0.1", TargetPort: 1234}, "")
	initial := st.EngineView()
	cfg := DefaultConfig(settings)
	s := buildSnapshot(&initial, cfg.ServerIP(), allLocal)
	// No tested operation changes the final set of peers or NIC addresses.
	e := &Engine{cfg: cfg, serverIP: cfg.ServerIP(), isLocal: allLocal, src: st,
		flows: newFlowTable(), peers: desiredPeers(s, initial.PSKs), nicAddrs: maps.Clone(s.vips)}
	initial.Wipe()
	e.snap.Store(s)
	sync := func() {
		t.Helper()
		if err := e.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	admit := func(d store.Device, sv store.Service) *flow {
		t.Helper()
		id := stack.TransportEndpointID{
			RemoteAddress: tcpip.AddrFrom4(d.TunnelIP.Addr().As4()),
			LocalAddress:  tcpip.AddrFrom4(sv.VirtualIP.As4()), LocalPort: sv.Port,
		}
		target, ok := e.admit(id, sv.Proto)
		if !ok || target.grantGeneration == 0 {
			t.Fatal("missing live VIP grant")
		}
		return e.newFlow(id, sv.Proto, target, func() {})
	}
	open := func(d store.Device, sv store.Service) *flow {
		t.Helper()
		f := admit(d, sv)
		if !e.register(f) {
			t.Fatal("freshly admitted VIP flow refused")
		}
		t.Cleanup(func() { e.flows.remove(f) })
		return f
	}
	regrant := func(app store.Service) {
		t.Helper()
		if err := st.RemoveGrant(viewer.ID, app.ID); err != nil {
			t.Fatal(err)
		}
		if err := st.AddGrant(viewer.ID, app.ID); err != nil {
			t.Fatal(err)
		}
	}
	a, b, c, d := open(viewer, web), open(other, web), open(viewer, shell), open(viewer, udp)
	// Ordinary VIP clients do not need a policy stream. A rename and an
	// unrelated stream change must not disturb any of their connections.
	web.Name = "site"
	if _, err := st.UpdateService(web); err != nil {
		t.Fatal(err)
	}
	st.BeginAppSession(other.ID)()
	sync()
	if e.flows.count("") != 4 {
		t.Fatal("unrelated changes reset VIP flows")
	}
	pending := admit(viewer, shell) // dial began before withdrawal
	regrant(web)
	regrant(shell)
	sync()
	if !a.killed.Load() || b.killed.Load() || !c.killed.Load() || d.killed.Load() {
		t.Fatal("regrant did not retire exactly the affected device/service pairs")
	}
	if e.register(pending) || !pending.killed.Load() {
		t.Fatal("late registration inherited a new grant")
	}
	newShell := open(viewer, shell)
	end()
	t.Cleanup(st.BeginAppSession(host.ID))
	sync()
	if !newShell.killed.Load() || !b.killed.Load() || d.killed.Load() {
		t.Fatal("provider interruption must retire just the device-backed VIP flows")
	}
	regrant(udp)
	sync()
	if !d.killed.Load() {
		t.Fatal("UDP association inherited a new grant")
	}
	retained := open(viewer, udp)
	unrelated := open(other, udp)
	key, err := st.DevicePSK(viewer.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	token, err := devicecatalog.DerivePurposeToken(key, st.ServerPublicKey(), viewer.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	state, err := st.ChangeDevicePurpose(viewer.ID, token, devicecatalog.PurposeChange{Target: "home"})
	if err != nil {
		t.Fatal(err)
	}
	sync()
	if retained.killed.Load() {
		t.Fatal("pending approval interrupted current traffic")
	}
	if _, err := st.DecidePurpose(viewer.ID, state.Request.ID, "approve", []string{udp.ID}, []string{udp.ApprovalKey()}); err != nil {
		t.Fatal(err)
	}
	sync()
	if !retained.killed.Load() || unrelated.killed.Load() {
		t.Fatal("purpose change must retire even a retained service for that viewer alone")
	}
	open(viewer, udp)
}

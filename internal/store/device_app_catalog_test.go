package store

import (
	"errors"
	"slices"
	"testing"

	"lazywolf/internal/devicecatalog"
)

func appCatalog(t *testing.T, s *Store, device Device, policy bool) devicecatalog.Reply {
	t.Helper()
	token := catalogToken(t, s, device.ID)
	defer clear(token[:])
	r, err := s.DeviceAppCatalog(device.ID, token, policy)
	if err != nil || r.Validate() != nil {
		t.Fatalf("invalid app catalog, read error %v", err)
	}
	return r
}

func noAppRoutes(t *testing.T, r devicecatalog.Reply) {
	t.Helper()
	if len(r.Peers)+len(r.Routes)+len(r.Published) != 0 {
		t.Errorf("unexpected peers=%d routes=%d published=%d", len(r.Peers), len(r.Routes), len(r.Published))
	}
}

func mustOfficeDevice(t *testing.T, s *Store, name string, activate bool) Device {
	t.Helper()
	d, err := s.AddDeviceForPurpose(name, devicecatalog.PurposeOffice)
	if err != nil {
		t.Fatal(err)
	}
	if activate {
		if err := s.ActivateDevice(d.ID, randKey(t)); err != nil {
			t.Fatal(err)
		}
		d, _ = s.Device(d.ID)
	}
	return d
}

func enhancedStore(t *testing.T) (*Store, Device, Device) {
	t.Helper()
	s, _ := open(t)
	t.Cleanup(s.Close)
	set := s.Settings()
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	a, b := mustOfficeDevice(t, s, "provider", true), mustOfficeDevice(t, s, "viewer", true)
	t.Cleanup(s.BeginAppSession(a.ID))
	t.Cleanup(s.BeginAppSession(b.ID))
	return s, a, b
}

func TestDeviceAppCatalogScopedBidirectionalPeers(t *testing.T) {
	s, provider, viewer := enhancedStore(t)
	other := mustOfficeDevice(t, s, "other", true)
	t.Cleanup(s.BeginAppSession(other.ID))
	pending := mustOfficeDevice(t, s, "pending", false)
	published := Service{Name: "terminal", Port: 2222, Proto: TCP, TargetPort: 22}
	ssh, err := s.AddServiceWithGrants(published, provider.ID, []string{viewer.ID, pending.ID})
	if err != nil {
		t.Fatal(err)
	}
	out := appCatalog(t, s, viewer, true)
	if len(out.Routes) != 1 || out.Routes[0].Generation == 0 {
		t.Fatal("missing direct grant generation")
	}
	gen := out.Routes[0].Generation
	if len(out.Services) != 1 || out.Services[0].ID != ssh.ID || out.Services[0].Port != 2222 ||
		len(out.Peers) != 1 || out.Peers[0].ID != provider.ID || len(out.Published) != 0 ||
		!slices.Equal(out.Routes, []devicecatalog.AppRoute{{ServiceID: ssh.ID, PeerID: provider.ID, Port: 22, Generation: gen}}) {
		t.Fatal("viewer must see only the provider and the granted app, with separate access and target ports")
	}
	in := appCatalog(t, s, provider, true)
	if len(in.Services) != 0 || len(in.Peers) != 1 || in.Peers[0].ID != viewer.ID ||
		!slices.Equal(in.Published, []uint16{22}) ||
		!slices.Equal(in.Routes, []devicecatalog.AppRoute{{ServiceID: ssh.ID, PeerID: viewer.ID, Port: 22, Inbound: true, Generation: gen}}) {
		t.Fatal("provider must see only the active recipient and its approved inbound port")
	}
	unrelated := appCatalog(t, s, other, true)
	noAppRoutes(t, unrelated)
	if len(unrelated.Services) != 0 {
		t.Fatal("ungranted viewer sees a service")
	}
	legacy := appCatalog(t, s, viewer, false)
	noAppRoutes(t, legacy)
	noAppRoutes(t, appCatalog(t, s, provider, false))
	if !slices.Equal(legacy.Services, out.Services) {
		t.Fatal("legacy consumer lost its granted VIP")
	}
	token := catalogToken(t, s, viewer.ID)
	defer clear(token[:])
	if _, err := s.DeviceAppCatalog(provider.ID, token, true); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal("viewer token authorized provider read")
	}
	if err := s.AddGrant(other.ID, ssh.ID); err != nil {
		t.Fatal(err)
	}
	in = appCatalog(t, s, provider, true)
	if len(in.Peers) != 2 || len(in.Routes) != 2 || !slices.Equal(in.Published, []uint16{22}) {
		t.Fatal("second recipient should have its own route to the same published port")
	}
	if err := s.RemoveGrant(viewer.ID, ssh.ID); err != nil {
		t.Fatal(err)
	}
	out = appCatalog(t, s, viewer, true)
	noAppRoutes(t, out)
	in = appCatalog(t, s, provider, true)
	if len(out.Services) != 0 || len(in.Peers) != 1 || in.Peers[0].ID != other.ID ||
		len(in.Routes) != 1 || in.Routes[0].PeerID != other.ID {
		t.Fatal("grant withdrawal did not remove exactly one recipient on both sides")
	}
	if err := s.RevokeDevice(other.ID); err != nil {
		t.Fatal(err)
	}
	noAppRoutes(t, appCatalog(t, s, provider, true))
}

func grantGeneration(t *testing.T, s *Store, provider, viewer Device, app Service) uint64 {
	t.Helper()
	var in, out uint64
	for _, r := range appCatalog(t, s, viewer, true).Routes {
		if !r.Inbound && r.ServiceID == app.ID && r.PeerID == provider.ID {
			out = r.Generation
		}
	}
	for _, r := range appCatalog(t, s, provider, true).Routes {
		if r.Inbound && r.ServiceID == app.ID && r.PeerID == viewer.ID {
			in = r.Generation
		}
	}
	if in == 0 || in != out {
		t.Fatalf("inconsistent generations: inbound=%d outbound=%d", in, out)
	}
	return in
}

func TestDirectGrantGenerationSurvivesOnlyContinuousAuthorization(t *testing.T) {
	s, provider, viewer := enhancedStore(t)
	other := mustOfficeDevice(t, s, "other", true)
	t.Cleanup(s.BeginAppSession(other.ID))
	app, err := s.AddServiceWithGrants(Service{Name: "shell", Proto: TCP, Port: 22, TargetPort: 22}, provider.ID, []string{viewer.ID, other.ID})
	if err != nil {
		t.Fatal(err)
	}
	desktop, err := s.AddServiceWithGrants(Service{Name: "desktop", Proto: TCP, Port: 3389, TargetPort: 3389}, provider.ID, []string{viewer.ID})
	if err != nil {
		t.Fatal(err)
	}
	generation := func() uint64 { return grantGeneration(t, s, provider, viewer, app) }
	initial := generation()
	otherGen := grantGeneration(t, s, provider, other, app)
	desktopGen := grantGeneration(t, s, provider, viewer, desktop)
	if err := s.RenameDevice(provider.ID, "new provider name"); err != nil {
		t.Fatal(err)
	}
	app.Name = "terminal"
	if _, err := s.UpdateService(app); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGrant(viewer.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	if generation() != initial {
		t.Fatal("display change or idempotent grant interrupted the route")
	}
	// Do not read the intermediate snapshot: the event stream can coalesce it.
	if err := s.RemoveGrant(viewer.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGrant(viewer.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	afterGrant := generation()
	if afterGrant == initial || grantGeneration(t, s, provider, other, app) != otherGen ||
		grantGeneration(t, s, provider, viewer, desktop) != desktopGen {
		t.Fatal("regrant must invalidate exactly the affected recipient and service")
	}
	for _, protect := range []*bool{Bool(true), nil} {
		app.LoginProtect = protect
		if _, err := s.UpdateService(app); err != nil {
			t.Fatal(err)
		}
	}
	afterProxy := generation()
	if afterProxy == afterGrant || grantGeneration(t, s, provider, other, app) == otherGen ||
		grantGeneration(t, s, provider, viewer, desktop) != desktopGen {
		t.Fatal("proxy-only interval did not retire just the affected app's direct grants")
	}
	for _, path := range []string{ConnectPathDirect, ConnectPathEnhanced} {
		set := s.Settings()
		set.ConnectPath = path
		if err := s.UpdateSettings(set); err != nil {
			t.Fatal(err)
		}
	}
	if generation() == afterProxy || grantGeneration(t, s, provider, viewer, desktop) == desktopGen {
		t.Fatal("mode change retained a direct route")
	}
}

func TestDirectGrantGenerationTracksLastStreamOfEitherDevice(t *testing.T) {
	s, a, b := enhancedStore(t)
	c := mustOfficeDevice(t, s, "third", true)
	end := s.BeginAppSession(c.ID)
	t.Cleanup(end)
	share := func(provider Device, recipients ...string) Service {
		t.Helper()
		app, err := s.AddServiceWithGrants(Service{Name: provider.Name, Proto: TCP, Port: 22, TargetPort: 22}, provider.ID, recipients)
		if err != nil {
			t.Fatal(err)
		}
		return app
	}
	fromA, fromC := share(a, b.ID, c.ID), share(c, a.ID)
	ab, ac, ca := grantGeneration(t, s, a, b, fromA), grantGeneration(t, s, a, c, fromA), grantGeneration(t, s, c, a, fromC)
	endSecond := s.BeginAppSession(c.ID)
	end()
	if grantGeneration(t, s, a, c, fromA) != ac || grantGeneration(t, s, c, a, fromC) != ca {
		t.Fatal("overlapping streams are continuous authorization")
	}
	endSecond()
	t.Cleanup(s.BeginAppSession(c.ID))
	if grantGeneration(t, s, a, c, fromA) == ac || grantGeneration(t, s, c, a, fromC) == ca ||
		grantGeneration(t, s, a, b, fromA) != ab {
		t.Fatal("session interruption must retire only routes involving that device")
	}
}

func TestDeviceAppCatalogProxyOnly(t *testing.T) {
	s, provider, viewer := enhancedStore(t)
	apps := []Service{
		{Name: "website", Port: 80, Proto: TCP, TargetPort: 80, HTTPCompat: true},
		{Name: "protected terminal", Port: 22, Proto: TCP, TargetPort: 22, LoginProtect: Bool(true)},
	}
	for _, app := range apps {
		if _, err := s.AddServiceWithGrants(app, provider.ID, []string{viewer.ID}); err != nil {
			t.Fatal(err)
		}
	}
	out := appCatalog(t, s, viewer, true)
	noAppRoutes(t, out)
	if len(out.Services) != 2 {
		t.Fatal("missing proxy-only app")
	}
	in := appCatalog(t, s, provider, true)
	slices.Sort(in.Published)
	if len(in.Services)+len(in.Peers)+len(in.Routes) != 0 || !slices.Equal(in.Published, []uint16{22, 80}) {
		t.Fatal("strict and HTTP-compatible apps must not gain a direct route")
	}
}

func TestDeviceAppCatalogHidesUnavailableProviders(t *testing.T) {
	s, provider, viewer := enhancedStore(t)
	published := Service{Name: "desktop", Port: 3389, Proto: TCP, TargetHost: provider.TunnelIP.Addr().String(), TargetPort: 3389}
	app, err := s.AddServiceWithGrants(published, "", []string{viewer.ID})
	if err != nil {
		t.Fatal(err)
	}
	allowed := func() bool {
		_, _, ok := s.Authorized(viewer.TunnelIP.Addr(), app.VirtualIP, app.Port, app.Proto)
		return ok
	}
	if !allowed() {
		t.Fatal("enhanced provider grant not honored")
	}
	local := mustService(t, s, "photos", 80)
	if err := s.AddGrant(viewer.ID, local.ID); err != nil {
		t.Fatal(err)
	}
	onlyLocal := func() {
		t.Helper()
		if allowed() {
			t.Fatal("access to an unavailable provider was authorized")
		}
		for _, policy := range []bool{false, true} {
			r := appCatalog(t, s, viewer, policy)
			noAppRoutes(t, r)
			if len(r.Services) != 1 || r.Services[0].ID != local.ID {
				t.Fatal("provider should be filtered without affecting local services")
			}
		}
	}
	set := s.Settings()
	set.ConnectPath = ConnectPathDirect
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	onlyLocal()
	noAppRoutes(t, appCatalog(t, s, provider, true))
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if r := appCatalog(t, s, viewer, true); len(r.Services) != 2 || len(r.Routes) != 1 {
		t.Fatal("enhanced access did not return with the original grant")
	}
	if err := s.RevokeDevice(provider.ID); err != nil {
		t.Fatal(err)
	}
	onlyLocal()
	if _, err := s.DeleteDevice(provider.ID); err != nil {
		t.Fatal(err)
	}
	onlyLocal()
}

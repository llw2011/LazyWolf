package store

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"lazywolf/internal/devicecatalog"
)

func TestBrowserSitePublishRequiresReviewedPurpose(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	set := s.Settings()
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	d := mustDevice(t, s, "viewer", true)
	token := catalogToken(t, s, d.ID)
	defer clear(token[:])
	s.ObserveBrowserCapability(d.ID, token, devicecatalog.StaticWindows)
	window := Service{Kind: KindBrowser, Name: "Window", TargetHost: "127.0.0.1", TargetPort: 8080, Port: 80, Proto: TCP}
	request := requestPurpose(t, s, d.ID, devicecatalog.PurposeOffice)
	for _, stale := range []string{"", "other"} {
		_, err := s.AddReviewedService(window, "", []string{d.ID}, map[string]string{d.ID: stale})
		if !errors.Is(err, ErrPurposeConflict) || len(s.Grants()) != 0 || len(s.Services()) != 0 {
			t.Fatal("unreviewed application shared", err)
		}
	}
	if _, err := s.AddReviewedService(window, "", []string{d.ID}, map[string]string{d.ID: request}); err != nil {
		t.Fatal(err)
	}
}

func TestDashboardAdmissionAndRevocation(t *testing.T) {
	s, dir := open(t)
	defer s.Close()
	d := mustDevice(t, s, "viewer", true)
	cat := catalogToken(t, s, d.ID)
	defer clear(cat[:])
	draft := Service{Kind: KindDashboard, Name: "Stats", TargetHost: "127.0.0.1", TargetPort: 8080, Port: 80, Proto: TCP}
	s.ObserveBrowserCapability(d.ID, cat, devicecatalog.DynamicWindows)
	if _, err := s.AddServiceWithGrants(draft, "", []string{d.ID}); !errors.Is(err, ErrDashboardRequired) ||
		len(s.Grants()) != 0 || len(s.Services()) != 0 {
		t.Fatal("legacy device received dashboard", err)
	}
	s.ObserveBrowserCapability(d.ID, cat, devicecatalog.DashboardWindows)
	app, err := s.AddServiceWithGrants(draft, "", []string{d.ID})
	if err != nil || app.CanMesh() || s.BrowserCapability(d.ID) != "dashboard" {
		t.Fatal("dashboard publication failed", err)
	}
	if _, _, ok := s.Authorized(d.TunnelIP.Addr(), app.VirtualIP, app.Port, app.Proto); ok {
		t.Fatal("dashboard grant authorized raw traffic")
	}
	psk, err := s.DevicePSK(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	token, err := devicecatalog.DeriveWindowToken(psk, s.ServerPublicKey(), d.ID, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	for _, level := range []devicecatalog.BrowserLevel{devicecatalog.NoWindows, devicecatalog.StaticWindows, devicecatalog.DynamicWindows, 255} {
		r, err := s.DeviceCatalogFor(d.ID, cat, true, level)
		if err != nil || len(r.Services)+len(r.Routes)+len(r.Published) != 0 {
			t.Fatal("dashboard leaked into an incompatible catalog", level)
		}
		if grant, err := s.OpenBrowserSiteGrant(d.ID, app.ID, token, level); !errors.Is(err, ErrCatalogUnauthorized) || grant != (BrowserSiteGrant{}) {
			t.Fatal("legacy viewer bypassed admission", level)
		}
	}
	r, err := s.DeviceCatalogFor(d.ID, cat, true, devicecatalog.DashboardWindows)
	if err != nil || r.Validate() != nil || len(r.Services) != 1 || !r.Services[0].Dashboard ||
		!r.Services[0].Browser || len(r.Routes)+len(r.Published) != 0 {
		t.Fatal("dashboard missing or treated as a forwarded port", err)
	}
	for _, kind := range []string{"", KindBrowser, KindDynamicBrowser} {
		changed := app
		changed.Kind = kind
		if _, err := s.UpdateService(changed); err == nil {
			t.Fatal("in-place privilege change allowed", kind)
		}
	}
	s.Close()
	back, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	g, err := back.OpenBrowserSiteGrant(d.ID, app.ID, token, devicecatalog.DashboardWindows)
	if err != nil || g.Kind != KindDashboard || g.Revoked == nil || g.Start != "http://127.0.0.1:8080/" {
		t.Fatal("dashboard scope lost across restart", err)
	}
	if err := back.RemoveGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	requireAppRevoked(t, g.Revoked)
}

func TestBrowserDynamicRequiresBothCapabilities(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	d := mustDevice(t, s, "viewer", true)
	cat := catalogToken(t, s, d.ID)
	defer clear(cat[:])
	s.ObserveBrowserCapability(d.ID, cat, devicecatalog.DynamicWindows)
	app, err := s.AddServiceWithGrants(Service{Kind: KindDynamicBrowser, Name: "Dynamic", TargetHost: "127.0.0.1", TargetPort: 8080, Port: 80, Proto: TCP}, "", []string{d.ID})
	if err != nil || app.CanMesh() {
		t.Fatal("expected an isolated browser", err)
	}
	for _, level := range []devicecatalog.BrowserLevel{devicecatalog.NoWindows, devicecatalog.StaticWindows, devicecatalog.DynamicWindows} {
		reply, err := s.DeviceCatalogFor(d.ID, cat, false, level)
		want := 0
		if level == devicecatalog.DynamicWindows {
			want = 1
		}
		if err != nil || len(reply.Services) != want || len(reply.Routes) != 0 || (want == 1 && !reply.Services[0].Browser) {
			t.Fatal("wrong window capability", level, err)
		}
	}
	psk, err := s.DevicePSK(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	token, err := devicecatalog.DeriveWindowToken(psk, s.ServerPublicKey(), d.ID, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	if g, err := s.OpenBrowserSiteGrant(d.ID, app.ID, token, devicecatalog.StaticWindows); err != ErrCatalogUnauthorized || g != (BrowserSiteGrant{}) {
		t.Fatal("legacy client opened dynamic window")
	}
	if g, err := s.OpenBrowserSiteGrant(d.ID, app.ID, token, devicecatalog.DynamicWindows); err != nil || g.Kind != KindDynamicBrowser || g.Revoked == nil {
		t.Fatal("dynamic page not admitted", err)
	}
}

func TestBrowserGrantScope(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	d := mustDevice(t, s, "viewer", true)
	other := mustDevice(t, s, "other", true)
	cat := catalogToken(t, s, d.ID)
	defer clear(cat[:])
	s.ObserveBrowserCapability(d.ID, cat, devicecatalog.StaticWindows)
	app, err := s.AddServiceWithGrants(Service{Kind: KindBrowser, Name: "Home", TargetHost: "127.0.0.1", TargetPort: 8080, Port: 80, Proto: TCP}, "", []string{d.ID})
	if err != nil {
		t.Fatal(err)
	}
	if app.CanMesh() {
		t.Fatal("browser is a mesh endpoint")
	}
	if legacy, err := s.DeviceCatalog(d.ID, cat); err != nil || len(legacy) != 0 {
		t.Fatal("legacy service leak", err)
	}
	got, err := s.DeviceCatalogFor(d.ID, cat, false, devicecatalog.StaticWindows)
	if err != nil || len(got.Services) != 1 || !got.Services[0].Browser || got.Services[0].ID != app.ID || len(got.Routes) != 0 || len(got.Published) != 0 {
		t.Fatal("bad mobile catalog", err)
	}
	psk, err := s.DevicePSK(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	token, err := devicecatalog.DeriveWindowToken(psk, s.ServerPublicKey(), d.ID, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	deny := func(device, id string, key [32]byte) {
		t.Helper()
		if g, err := s.OpenBrowserSiteGrant(device, id, key, devicecatalog.StaticWindows); err != ErrCatalogUnauthorized || g != (BrowserSiteGrant{}) {
			t.Fatal("accepted invalid grant")
		}
	}
	deny(other.ID, app.ID, token)
	deny(d.ID, app.ID, cat)
	web := mustService(t, s, "web", 80)
	if err := s.AddGrant(d.ID, web.ID); err != nil {
		t.Fatal(err)
	}
	webToken, err := devicecatalog.DeriveWindowToken(psk, s.ServerPublicKey(), d.ID, web.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(webToken[:])
	deny(d.ID, web.ID, webToken)
	deny(d.ID, app.ID, webToken)
	g, err := s.OpenBrowserSiteGrant(d.ID, app.ID, token, devicecatalog.StaticWindows)
	if err != nil || g.Kind != KindBrowser || g.Start != "http://127.0.0.1:8080/" || g.Revoked == nil || g.CertificateSHA256 != "" || g.AllowExpired {
		t.Fatal("admission failed", err)
	}
	app.Kind = ""
	if _, err := s.UpdateService(app); err == nil {
		t.Fatal("browser downgraded to raw port")
	}
	if err := s.RemoveGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	requireAppRevoked(t, g.Revoked)
	deny(d.ID, app.ID, token)
	if err := s.AddGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	now, err := s.OpenBrowserSiteGrant(d.ID, app.ID, token, devicecatalog.StaticWindows)
	if err != nil || now.Revoked == g.Revoked {
		t.Fatal("grant reused", err)
	}
	if err := s.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	requireAppRevoked(t, now.Revoked)
	deny(d.ID, app.ID, token)
}

func TestBrowserGrantRequiresDeclaredSupport(t *testing.T) {
	s, dir := open(t)
	defer s.Close()
	viewer := mustDevice(t, s, "viewer", true)
	other := mustDevice(t, s, "second", true)
	pending := mustDevice(t, s, "invited", false)
	app := Service{Kind: KindDynamicBrowser, Name: "Dynamic", TargetHost: "127.0.0.1", TargetPort: 8080, Port: 80, Proto: TCP}
	token := catalogToken(t, s, viewer.ID)
	defer clear(token[:])
	gen := s.Generation()
	s.ObserveBrowserCapability(other.ID, token, devicecatalog.DynamicWindows)
	s.ObserveBrowserCapability(pending.ID, token, devicecatalog.DynamicWindows)
	s.ObserveBrowserCapability(viewer.ID, token, devicecatalog.DynamicWindows)
	if s.Generation() != gen || s.BrowserCapability(other.ID) != "unknown" || s.BrowserCapability(pending.ID) != "unknown" {
		t.Fatal("capability changed state or crossed device credentials")
	}
	for _, id := range []string{other.ID, pending.ID} {
		if _, err := s.AddServiceWithGrants(app, "", []string{viewer.ID, id}); !errors.Is(err, ErrBrowserCapabilityUnknown) {
			t.Fatal("allowed a recipient without a declaration", err)
		}
		if len(s.Grants()) != 0 || len(s.Services()) != 0 {
			t.Fatal("partial publication committed")
		}
	}
	window, err := s.AddServiceWithGrants(app, "", []string{viewer.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddGrant(pending.ID, window.ID); !errors.Is(err, ErrBrowserCapabilityUnknown) {
		t.Fatal("pre-authorized a browser for an invitation", err)
	}
	ordinary := mustService(t, s, "ssh", 22)
	if err := s.AddGrant(pending.ID, ordinary.ID); err != nil {
		t.Fatal("pre-authorizing an ordinary app broke", err)
	}
	grants := s.Grants()
	s.Close()
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.BrowserCapability(viewer.ID) != "unknown" || !slices.Equal(reopened.Grants(), grants) {
		t.Fatal("capability persisted or existing grants were lost")
	}
	if err := reopened.RemoveGrant(viewer.ID, window.ID); err != nil {
		t.Fatal(err)
	}
	if err := reopened.AddGrant(viewer.ID, window.ID); !errors.Is(err, ErrBrowserCapabilityUnknown) {
		t.Fatal("removing a legacy grant permitted regrant without confirmation", err)
	}
	reopened.ObserveBrowserCapability(viewer.ID, token, devicecatalog.DynamicWindows)
	if err := reopened.RevokeDevice(viewer.ID); err != nil {
		t.Fatal(err)
	}
	reopened.ObserveBrowserCapability(viewer.ID, token, devicecatalog.DynamicWindows)
	if reopened.BrowserCapability(viewer.ID) != "unknown" {
		t.Fatal("retained the declaration of a revoked device")
	}
}

func TestPurposeBrowserGrantChecksOnlyNewWindows(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	set := s.Settings()
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	d := mustDevice(t, s, "viewer", true)
	token := catalogToken(t, s, d.ID)
	defer clear(token[:])
	s.ObserveBrowserCapability(d.ID, token, devicecatalog.StaticWindows)
	static, err := s.AddServiceWithGrants(Service{Kind: KindBrowser, Name: "Static", TargetHost: "127.0.0.1", TargetPort: 8080, Port: 80, Proto: TCP}, "", []string{d.ID})
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := s.AddService(Service{Kind: KindDynamicBrowser, Name: "Dynamic", TargetHost: "127.0.0.1", TargetPort: 8081, Port: 80, Proto: TCP})
	if err != nil {
		t.Fatal(err)
	}
	request := requestPurpose(t, s, d.ID, devicecatalog.PurposeOffice)
	approve := func(app Service) error {
		_, err := s.DecidePurpose(d.ID, request, "approve", []string{app.ID}, []string{app.ApprovalKey()})
		return err
	}
	if err := approve(dynamic); !errors.Is(err, ErrBrowserDynamicRequired) {
		t.Fatal("static client received dynamic window", err)
	}
	if got, _ := s.Device(d.ID); got.PurposeRequest.ID != request || got.Purpose != d.Purpose || !slices.Equal(s.Grants(), []Grant{{DeviceID: d.ID, ServiceID: static.ID}}) {
		t.Fatal("failed approval changed pending request or prior grants")
	}
	s.ObserveBrowserCapability(d.ID, token, devicecatalog.NoWindows)
	if err := approve(dynamic); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatal("unsupported client received dynamic window", err)
	}
	if err := approve(static); err != nil {
		t.Fatal("could not retain a pre-existing assignment", err)
	}
}

func TestBrowserRejectsInvalidTargets(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	base := Service{Name: "Window", Proto: TCP, Port: 80, TargetHost: "127.0.0.1", TargetPort: 80, Kind: KindBrowser}
	for _, ip := range []string{"host.local", "example.com", "192.0.2.25", "::1", "127.1", "10.66.66.2", "10.66.67.2", "user@127.0.0.1", "127.0.0.1/"} {
		app := base
		app.TargetHost = ip
		if _, err := s.AddService(app); err == nil {
			t.Fatalf("accepted %q", ip)
		}
	}
	for _, mutate := range []func(*Service){
		func(a *Service) { a.HTTPCompat = true }, func(a *Service) { a.LoginProtect = Bool(false) },
		func(a *Service) { a.Port = 22 }, func(a *Service) { a.TargetPort = 0 }, func(a *Service) { a.Proto = UDP },
		func(a *Service) { a.FolderRoot = "mixed" },
	} {
		app := base
		mutate(&app)
		if _, err := s.AddService(app); err == nil {
			t.Fatal("mixed mode accepted")
		}
	}
}

func TestBrowserTLSValidation(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	pin := strings.Repeat("ab", 32)
	app := Service{Name: "Window", Proto: TCP, Port: 80, TargetHost: "127.0.0.1", TargetPort: 9443, Kind: KindBrowser}
	data, err := json.Marshal(app)
	if err != nil || strings.Contains(string(data), "browser_") {
		t.Fatal("HTTP window changed the old state representation", err)
	}
	for _, mutate := range []func(*Service){
		func(sv *Service) { sv.BrowserCertSHA256 = pin },
		func(sv *Service) { sv.BrowserAllowExpired = true },
		func(sv *Service) { sv.BrowserHTTPS, sv.BrowserAllowExpired = true, true },
		func(sv *Service) { sv.Kind, sv.BrowserHTTPS = "", true },
		func(sv *Service) { sv.Kind, sv.BrowserCertSHA256 = "", pin },
		func(sv *Service) { sv.Kind, sv.BrowserAllowExpired = "", true },
	} {
		draft := app
		mutate(&draft)
		if _, err := s.AddService(draft); !errors.Is(err, ErrInvalid) {
			t.Fatal("browser trust accepted outside a pinned HTTPS window", err)
		}
	}
	app.BrowserHTTPS = true
	for _, bad := range []string{"0", strings.Repeat("0", 64), pin[1:], pin + "1", strings.ToUpper(pin), "g" + pin[1:], pin + " ", " " + pin[1:]} {
		app.BrowserCertSHA256 = bad
		if _, err := s.AddService(app); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted malformed certificate digest", err)
		}
	}
	app.BrowserCertSHA256 = pin
	if err := migrate(&State{Version: 11, Services: []Service{app}}); !errors.Is(err, ErrCorrupt) {
		t.Fatal("accepted trust overrides from a legacy state", err)
	}
	if _, err := s.AddService(app); err != nil {
		t.Fatal(err)
	}
	app.Name, app.BrowserCertSHA256, app.BrowserHTTPS = "Same listener", "", false
	if _, err := s.AddService(app); !errors.Is(err, ErrBrowserSiteDuplicate) {
		t.Fatal("another protocol bypassed duplicate target detection", err)
	}
}

func TestBrowserTLSLeaseAndPersistence(t *testing.T) {
	s, dir := open(t)
	defer s.Close()
	d := mustDevice(t, s, "viewer", true)
	cat := catalogToken(t, s, d.ID)
	defer clear(cat[:])
	s.ObserveBrowserCapability(d.ID, cat, devicecatalog.DynamicWindows)
	app, err := s.AddServiceWithGrants(Service{
		Kind: KindDynamicBrowser, Name: "Window", TargetHost: "127.0.0.1", TargetPort: 9443, Port: 80, Proto: TCP,
	}, "", []string{d.ID})
	if err != nil {
		t.Fatal(err)
	}
	grants := s.Grants()
	psk, err := s.DevicePSK(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	token, err := devicecatalog.DeriveWindowToken(psk, s.ServerPublicKey(), d.ID, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	first := watchApp(t, s, d, app)
	change := BrowserSiteChange{TargetHost: app.TargetHost, TargetPort: app.TargetPort, BrowserHTTPS: true, DeviceIDs: []string{d.ID}}
	pin := strings.Repeat("ab", 32)
	for _, step := range []struct {
		pin     string
		expired bool
	}{
		{"", false}, {pin, false}, {pin, true}, {strings.Repeat("cd", 32), true},
	} {
		change.ApprovalKey = app.ApprovalKey()
		change.BrowserCertSHA256, change.BrowserAllowExpired = step.pin, step.expired
		candidate, err := s.ReviewBrowserSite(app.ID, change)
		if err != nil || candidate.ApprovalKey() == change.ApprovalKey || first != watchApp(t, s, d, app) {
			t.Fatal("preview did not isolate the new TLS settings", err)
		}
		updated, err := s.UpdateBrowserSite(app.ID, change)
		if err != nil || updated != candidate || updated.ID != app.ID || updated.VirtualIP != app.VirtualIP || !slices.Equal(grants, s.Grants()) {
			t.Fatal("updating browser trust lost identity or grants", err)
		}
		requireAppRevoked(t, first)
		if _, err := s.UpdateBrowserSite(app.ID, change); !errors.Is(err, ErrBrowserSiteChanged) {
			t.Fatal("accepted stale TLS decision", err)
		}
		g, err := s.OpenBrowserSiteGrant(d.ID, app.ID, token, devicecatalog.DynamicWindows)
		if err != nil || g.Kind != KindDynamicBrowser || g.Start != "https://127.0.0.1:9443/" || g.CertificateSHA256 != step.pin || g.AllowExpired != step.expired || g.Revoked == nil || g.Revoked == first {
			t.Fatal("window authorization returned mismatched TLS settings", err)
		}
		first, app = g.Revoked, updated
	}
	change.ApprovalKey = app.ApprovalKey()
	if _, err := s.UpdateBrowserSite(app.ID, change); err != nil || watchApp(t, s, d, app) != first {
		t.Fatal("unchanged trust interrupted a live window", err)
	}
	reply, err := s.DeviceCatalogFor(d.ID, cat, false, devicecatalog.DynamicWindows)
	if err != nil || len(reply.Services) != 1 || reply.Services[0].Port != 80 || !reply.Services[0].Browser || len(reply.Routes) != 0 {
		t.Fatal("HTTPS window changed catalog compatibility", err)
	}
	data, err := json.Marshal(reply)
	if err != nil || strings.Contains(string(data), app.BrowserCertSHA256) || strings.Contains(string(data), app.TargetHost) {
		t.Fatal("browser trust or destination disclosed to the device", err)
	}
	s.Close()
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if saved, err := reopened.Service(app.ID); err != nil || saved != app {
		t.Fatal("HTTPS settings not persisted", err)
	}
	change.TargetPort++
	change.BrowserCertSHA256, change.BrowserAllowExpired = "", false
	next, err := reopened.UpdateBrowserSite(app.ID, change)
	if err != nil || !next.BrowserHTTPS || next.BrowserCertSHA256 != "" || next.BrowserAllowExpired {
		t.Fatal("new target inherited the prior certificate", err)
	}
}

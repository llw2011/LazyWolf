package store

import "testing"

func appViewGeneration(s *Store, d Device, app Service) uint64 {
	v := s.EngineView()
	defer v.Wipe()
	return v.GrantGenerations[Grant{DeviceID: d.ID, ServiceID: app.ID}]
}

func watchApp(t *testing.T, s *Store, d Device, app Service) <-chan struct{} {
	t.Helper()
	ch, ok := s.WatchAppGrant(d.ID, app.ID, appViewGeneration(s, d, app))
	if !ok || ch == nil {
		t.Fatal("active grant not observable")
	}
	select {
	case <-ch:
		t.Fatal("new watch already closed")
	default:
	}
	return ch
}

func denyAppWatch(t *testing.T, s *Store, d Device, app Service, gen uint64) {
	t.Helper()
	if ch, ok := s.WatchAppGrant(d.ID, app.ID, gen); ok || ch != nil {
		t.Fatal("watch granted without an active proxy authorization")
	}
}

func requireAppRevoked(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case _, open := <-ch:
		if open {
			t.Fatal("watch sent a value instead of closing")
		}
	default:
		t.Fatal("revocation was not synchronous")
	}
}

func TestWatchAppGrantLifetime(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	d := mustDevice(t, s, "viewer", false)
	app := mustService(t, s, "web", 80)
	if err := s.AddGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	denyAppWatch(t, s, d, app, appViewGeneration(s, d, app))
	if err := s.ActivateDevice(d.ID, randKey(t)); err != nil {
		t.Fatal(err)
	}
	other := mustDevice(t, s, "other", true)
	firstGen := appViewGeneration(s, d, app)
	denyAppWatch(t, s, d, app, 0)
	denyAppWatch(t, s, other, app, firstGen)
	denyAppWatch(t, s, Device{}, app, firstGen)
	denyAppWatch(t, s, d, Service{}, firstGen)
	if s.appWatches != nil {
		t.Fatal("ordinary or denied access allocated watches")
	}
	gen := s.Generation()
	first := watchApp(t, s, d, app)
	if first != watchApp(t, s, d, app) || len(s.appWatches) != 1 || s.Generation() != gen {
		t.Fatal("observing the same grant created another lease or changed policy")
	}
	if err := s.RenameDevice(d.ID, "renamed"); err != nil {
		t.Fatal(err)
	}
	if watchApp(t, s, d, app) != first {
		t.Fatal("display name retired a continuous grant")
	}
	s.OnChange(func() { requireAppRevoked(t, first) })
	if err := s.RemoveGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	denyAppWatch(t, s, d, app, firstGen)
	if err := s.AddGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	// A request admitted just before removal must not attach to the new
	// grant, even after a fresh observer has created the next watch.
	denyAppWatch(t, s, d, app, firstGen)
	second := watchApp(t, s, d, app)
	denyAppWatch(t, s, d, app, firstGen)
	secondGen := appViewGeneration(s, d, app)
	if second == first {
		t.Fatal("old watch revived")
	}
	app.TargetPort++
	if _, err := s.UpdateService(app); err != nil {
		t.Fatal(err)
	}
	requireAppRevoked(t, second)
	denyAppWatch(t, s, d, app, secondGen)
	third := watchApp(t, s, d, app)
	thirdGen := appViewGeneration(s, d, app)
	if err := s.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	requireAppRevoked(t, third)
	denyAppWatch(t, s, d, app, thirdGen)
	if len(s.appWatches) != 0 {
		t.Fatal("retired watchers retained")
	}
}

func TestWatchAppGrantPurposeApproval(t *testing.T) {
	s, other, viewer := enhancedStore(t)
	app := mustService(t, s, "web", 80)
	for _, id := range []string{viewer.ID, other.ID} {
		if err := s.AddGrant(id, app.ID); err != nil {
			t.Fatal(err)
		}
	}
	old := watchApp(t, s, viewer, app)
	oldGen := appViewGeneration(s, viewer, app)
	control := watchApp(t, s, other, app)
	id := requestPurpose(t, s, viewer.ID, "home")
	if old != watchApp(t, s, viewer, app) {
		t.Fatal("pending request changed the grant")
	}
	if _, err := s.DecidePurpose(viewer.ID, id, "approve", []string{app.ID}, []string{app.ApprovalKey()}); err != nil {
		t.Fatal(err)
	}
	requireAppRevoked(t, old)
	denyAppWatch(t, s, viewer, app, oldGen)
	if watchApp(t, s, viewer, app) == old || watchApp(t, s, other, app) != control {
		t.Fatal("purpose approval must retire only the approved device's old grant")
	}
}

func TestWatchAppGrantTracksProxyProvider(t *testing.T) {
	s, viewer, _ := enhancedStore(t)
	provider := mustOfficeDevice(t, s, "third", true)
	stop := s.BeginAppSession(provider.ID)
	t.Cleanup(stop)
	app, err := s.AddServiceWithGrants(Service{Name: "web", Proto: TCP, Port: 80, TargetPort: 80}, provider.ID, []string{viewer.ID})
	if err != nil {
		t.Fatal(err)
	}
	first := watchApp(t, s, viewer, app)
	firstGen := appViewGeneration(s, viewer, app)
	overlap := s.BeginAppSession(provider.ID)
	stop()
	if watchApp(t, s, viewer, app) != first {
		t.Fatal("overlapping provider subscriptions interrupted the proxy")
	}
	overlap()
	requireAppRevoked(t, first)
	denyAppWatch(t, s, viewer, app, firstGen)
	t.Cleanup(s.BeginAppSession(provider.ID))
	denyAppWatch(t, s, viewer, app, firstGen)
	second := watchApp(t, s, viewer, app)
	secondGen := appViewGeneration(s, viewer, app)
	s.Close()
	requireAppRevoked(t, second)
	denyAppWatch(t, s, viewer, app, secondGen)
}

func TestWatchAppGrantStateUncertain(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	d := mustDevice(t, s, "viewer", true)
	app := mustService(t, s, "web", 80)
	if err := s.AddGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	ch := watchApp(t, s, d, app)
	gen := appViewGeneration(s, d, app)
	failAfterStateReplacement(t)
	if err := s.RenameDevice(d.ID, "renamed"); err == nil {
		t.Fatal("missing state failure")
	}
	requireAppRevoked(t, ch)
	denyAppWatch(t, s, d, app, gen)
}

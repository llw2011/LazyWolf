package store

import "testing"

func TestProxyGrantGenerationsAfterReopenAndRetarget(t *testing.T) {
	s, dir := open(t)
	d := mustDevice(t, s, "viewer", true)
	sv := mustService(t, s, "web", 80)
	if err := s.AddGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g := Grant{DeviceID: d.ID, ServiceID: sv.ID}
	generation := func() uint64 {
		t.Helper()
		view := s.EngineView()
		defer view.Wipe()
		gen := view.GrantGenerations[g]
		if gen == 0 {
			t.Fatal("missing proxy grant generation")
		}
		delete(view.GrantGenerations, g) // EngineView must not alias the store.
		return gen
	}
	initial := generation()
	if err := s.RenameDevice(d.ID, "new name"); err != nil {
		t.Fatal(err)
	}
	if generation() != initial {
		t.Fatal("reopened grant changed on first unrelated mutation")
	}
	for _, port := range []uint16{8080, 80} {
		sv.TargetPort = port
		if _, err := s.UpdateService(sv); err != nil {
			t.Fatal(err)
		}
	}
	if generation() == initial {
		t.Fatal("retargeting away and back retained the old proxy grant")
	}
}

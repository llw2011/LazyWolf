package store

import (
	"sync/atomic"
	"testing"
)

func TestEngineViewAndOnChange(t *testing.T) {
	s, _ := open(t)
	var calls atomic.Int32
	var lastGen atomic.Uint64
	s.OnChange(func() {
		calls.Add(1)
		v := s.EngineView() // callbacks may read the store (lock released)
		lastGen.Store(v.Generation)
		v.Wipe()
	})

	gen0 := s.Generation()
	active := mustDevice(t, s, "laptop", true) // AddDevice + ActivateDevice: 2 changes
	pending := mustDevice(t, s, "phone", false)
	svc := mustService(t, s, "rdp", 3389)
	if err := s.AddGrant(active.ID, svc.ID); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 5 {
		t.Fatalf("OnChange calls = %d, want 5", got)
	}
	if s.Generation() <= gen0 || lastGen.Load() != s.Generation() {
		t.Fatalf("generation %d → %d, callback saw %d", gen0, s.Generation(), lastGen.Load())
	}

	// A failed mutation publishes nothing and calls nobody.
	if err := s.AddGrant(active.ID, "nope"); err == nil {
		t.Fatal("grant to unknown service accepted")
	}
	if got := calls.Load(); got != 5 {
		t.Fatalf("failed mutation triggered OnChange (%d calls)", got)
	}

	v := s.EngineView()
	if len(v.Devices) != 2 || len(v.Services) != 1 || len(v.Grants) != 1 || v.Settings != s.Settings() {
		t.Fatalf("view: %d devices, %d services, %d grants", len(v.Devices), len(v.Services), len(v.Grants))
	}
	if _, ok := v.PSKs[pending.ID]; ok {
		t.Error("pending device's PSK in engine view")
	}
	want, err := s.DevicePSK(active.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := v.PSKs[active.ID]; !ok || got != want {
		t.Error("active device's PSK missing or different in engine view")
	}
	want.Zero()
	v.Wipe()
	if len(v.PSKs) != 0 {
		t.Error("Wipe left PSKs")
	}

	if err := s.RevokeDevice(active.ID); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 6 {
		t.Fatalf("revoke: OnChange calls = %d, want 6", got)
	}
	v = s.EngineView()
	defer v.Wipe()
	if len(v.PSKs) != 0 {
		t.Error("revoked device's PSK still in engine view")
	}
}

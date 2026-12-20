package store

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeleteDevice(t *testing.T) {
	s, dir, _ := claimStore(t)
	sv := mustService(t, s, "rdp", 3389)
	d := mustDevice(t, s, "laptop", false)
	tok := token(t)
	if _, err := s.CreateClaim(d.ID, ClaimLink, HashClaimToken(tok), ""); err != nil {
		t.Fatal(err)
	}
	key := randKey(t)
	if _, err := s.ConsumeLinkClaim(HashClaimToken(tok), key, "192.168.1.5"); err != nil {
		t.Fatal(err)
	}
	d, _ = s.Device(d.ID)
	if d.Status != StatusActive || d.PublicKey == "" {
		t.Fatalf("not activated: %s", d.Status)
	}
	if err := s.AddGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	other := mustDevice(t, s, "other", false)

	// Only revoked devices can be deleted; nothing changes otherwise.
	for _, id := range []string{d.ID, other.ID} {
		if _, err := s.DeleteDevice(id); !errors.Is(err, ErrNotRevoked) {
			t.Fatalf("delete %s: %v", id, err)
		}
	}
	if _, err := s.DeleteDevice("dev_none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete unknown: %v", err)
	}
	if len(s.Devices()) != 2 || len(s.Grants()) != 1 || len(s.Claims()) != 1 || len(s.DeletedDevices()) != 0 {
		t.Fatal("a refused delete changed state")
	}

	if err := s.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	tomb, err := s.DeleteDevice(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if tomb.ID != d.ID || tomb.Name != "laptop" || tomb.TunnelIP != d.TunnelIP || tomb.PublicKey != d.PublicKey || tomb.DeletedAt.IsZero() {
		t.Fatalf("tombstone of %s incomplete", tomb.ID)
	}
	if _, err := s.Device(d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("device still there: %v", err)
	}
	if len(s.Devices()) != 1 || len(s.Grants()) != 0 || len(s.Claims()) != 0 {
		t.Fatalf("grants/claims of the deleted device left: %d %d", len(s.Grants()), len(s.Claims()))
	}
	if _, err := s.DeleteDevice(d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}

	// The tunnel IP stays retired: new devices skip it.
	for _, name := range []string{"n1", "n2", "n3"} {
		if n := mustDevice(t, s, name, false); n.TunnelIP == d.TunnelIP {
			t.Fatalf("deleted device's IP %s handed out again", d.TunnelIP)
		}
	}

	// The key is never accepted again, by claim or by activation.
	n := mustDevice(t, s, "reuse", false)
	tok2 := token(t)
	if _, err := s.CreateClaim(n.ID, ClaimLink, HashClaimToken(tok2), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeLinkClaim(HashClaimToken(tok2), key, "192.168.1.5"); !errors.Is(err, ErrBadPublicKey) || !strings.Contains(err.Error(), "deleted device") {
		t.Fatalf("claim with a deleted device's key: %v", err)
	}
	if err := s.ActivateDevice(n.ID, key); !errors.Is(err, ErrInvalid) {
		t.Fatalf("activate with a deleted device's key: %v", err)
	}
	if got, _ := s.Device(n.ID); got.Status != StatusPending {
		t.Fatal("device activated with a retired key")
	}

	// Tombstones survive a reopen; the name may be reused.
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if ts := s2.DeletedDevices(); len(ts) != 1 || ts[0].PublicKey != key || ts[0].TunnelIP != d.TunnelIP {
		t.Fatal("tombstone not persisted")
	}
	if _, err := s2.AddDevice("laptop"); err != nil {
		t.Fatalf("reuse the name of a deleted device: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, FileName)); !bytes.Contains(data, []byte(`"deleted_devices": [`)) {
		t.Fatal("state.json lacks deleted_devices")
	}
}

// A device revoked while pending leaves a tombstone without a key.
func TestDeletePendingRevokedDevice(t *testing.T) {
	s, _ := open(t)
	d := mustDevice(t, s, "p", false)
	if err := s.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	tomb, err := s.DeleteDevice(d.ID)
	if err != nil || tomb.PublicKey != "" {
		t.Fatalf("delete: %v (key set: %v)", err, tomb.PublicKey != "")
	}
	if n := mustDevice(t, s, "q", false); n.TunnelIP == d.TunnelIP {
		t.Fatal("IP reused")
	}
}

func TestValidateTombstones(t *testing.T) {
	s, _ := open(t)
	live := mustDevice(t, s, "live", true)
	sv := mustService(t, s, "ssh", 22)
	gone := mustDevice(t, s, "gone", true)
	if err := s.RevokeDevice(gone.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteDevice(gone.ID); err != nil {
		t.Fatal(err)
	}
	base := s.st.clone()
	if err := base.validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*State){
		"ip in use":        func(st *State) { st.DeletedDevices[0].TunnelIP = live.TunnelIP },
		"not a /32":        func(st *State) { st.DeletedDevices[0].TunnelIP = netip.MustParsePrefix("10.66.66.0/24") },
		"ipv6":             func(st *State) { st.DeletedDevices[0].TunnelIP = netip.MustParsePrefix("fd00::5/128") },
		"key in use":       func(st *State) { st.DeletedDevices[0].PublicKey = live.PublicKey },
		"server key":       func(st *State) { st.DeletedDevices[0].PublicKey = st.ServerPublicKey },
		"bad key":          func(st *State) { st.DeletedDevices[0].PublicKey = "x" },
		"id of a device":   func(st *State) { st.DeletedDevices[0].ID = live.ID },
		"id of a service":  func(st *State) { st.DeletedDevices[0].ID = sv.ID },
		"name not UTF-8":   func(st *State) { st.DeletedDevices[0].Name = "a\xffb" },
		"name too long":    func(st *State) { st.DeletedDevices[0].Name = strings.Repeat("x", maxTombstoneName+1) },
		"no deleted_at":    func(st *State) { st.DeletedDevices[0].DeletedAt = time.Time{} },
		"duplicate":        func(st *State) { st.DeletedDevices = append(st.DeletedDevices, st.DeletedDevices[0]) },
		"grant to deleted": func(st *State) { st.Grants = append(st.Grants, Grant{DeviceID: gone.ID, ServiceID: sv.ID}) },
	} {
		st := base.clone()
		mod(&st)
		if err := st.validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Tombstone names are only sanity-checked: names today's device rules
	// reject (and stricter future rules might) still load.
	for _, n := range []string{"", " padded ", "tab\there", strings.Repeat("长", 300)} {
		st := base.clone()
		st.DeletedDevices[0].Name = n
		if validateName("device", n) == nil {
			t.Fatalf("%q: pick a name validateName rejects", n)
		}
		if err := st.validate(); err != nil {
			t.Errorf("tombstone name %q refused: %v", n, err)
		}
	}
	// A device may not take a tombstone's address either.
	st := base.clone()
	st.Devices[0].TunnelIP = st.DeletedDevices[0].TunnelIP
	if err := st.validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("device on a retired IP: %v", err)
	}
}

// A v4 state.json is migrated to v9 on Open with empty tombstone and token lists;
// a v4 file that already has deleted_devices is refused.
func TestMigrateV4(t *testing.T) {
	s, dir := open(t)
	mustDevice(t, s, "pc", true)
	path := filepath.Join(dir, FileName)
	data, _ := os.ReadFile(path)
	cur := []byte(`"version": 12,`)
	if !bytes.Contains(data, cur) || !bytes.Contains(data, []byte(`,
  "deleted_devices": []`)) || !bytes.Contains(data, []byte(`,
  "agent_tokens": []`)) {
		t.Fatal("unexpected state.json layout")
	}
	v4 := withoutRelaySettings(bytes.Replace(bytes.Replace(bytes.Replace(data, []byte(`,
  "agent_tokens": []`), nil, 1), []byte(`,
  "deleted_devices": []`), nil, 1), cur, []byte(`"version": 4,`), 1))
	if err := os.WriteFile(path, v4, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := Inspect(dir); r.StateErr != nil || r.SchemaOnDisk != 4 {
		t.Fatalf("Inspect: err=%v schema=%d", r.StateErr, r.SchemaOnDisk)
	}
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(s2.Warnings(), "\n"); !strings.Contains(w, "v4 to v12 (adds deleted-device tombstones, agent access tokens, control-token device and service allowlists, authorized folder apps, relay mode and listen settings, connect path (direct or enhanced), invitation purpose and approvals;") {
		t.Errorf("no migration warning: %q", w)
	}
	s2.Close()
	if got, _ := os.ReadFile(path); !bytes.Contains(got, cur) || !bytes.Contains(got, []byte(`"deleted_devices": []`)) {
		t.Error("state.json not rewritten as v12")
	}
	if bak, _ := os.ReadFile(filepath.Join(dir, BackupName)); !bytes.Equal(bak, v4) {
		t.Error("backup is not the v4 file")
	}

	bad := withoutRelaySettings(bytes.Replace(v4, []byte(`"version": 4,`), []byte(`"version": 4, "deleted_devices": [{"id":"dev_x","name":"x","tunnel_ip":"10.66.66.9/32","deleted_at":"2026-10-25T04:00:00Z"}],`), 1))
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
		t.Errorf("v4 with deleted_devices: %v", err)
	}
}

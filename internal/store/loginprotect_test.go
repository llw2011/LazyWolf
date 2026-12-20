package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const okHeadV3 = `{"version":3,"server_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","settings":{"listen_port":51888,"mtu":1412,"device_cidr":"10.66.66.0/24","service_cidr":"10.66.67.0/24"}`

// svcJSON is a valid service record plus extra fields.
func svcJSON(extra string) string {
	if extra != "" {
		extra = "," + extra
	}
	return `{"id":"svc_1","name":"rdp","virtual_ip":"10.66.67.2","port":3389,"proto":"tcp","target_host":"127.0.0.1","target_port":3389` + extra + `}`
}

func TestDecodeLoginProtect(t *testing.T) {
	for in, want := range map[string]*bool{
		svcJSON(`"login_protect":true`):  Bool(true),
		svcJSON(`"login_protect":false`): Bool(false),
		svcJSON(`"login_protect":null`):  nil,
		svcJSON(""):                      nil, // field absent
	} {
		st, from, err := decode([]byte(okHeadV3 + `,"services":[` + in + `]}`))
		if err != nil || from != 3 {
			t.Fatalf("%s: from=%d err=%v", in, from, err)
		}
		got := st.Services[0].LoginProtect
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("%s: login_protect %v, want %v", in, got, want)
		}
	}
}

func TestLoginProtectRoundTrip(t *testing.T) {
	s, dir := open(t)
	add := func(name string, p *bool) Service {
		sv, err := s.AddService(Service{Name: name, Port: 7862, Proto: TCP, TargetHost: "127.0.0.1", TargetPort: 7862, LoginProtect: p})
		if err != nil {
			t.Fatal(err)
		}
		return sv
	}
	in := Bool(true)
	on, off, auto := add("on", in), add("off", Bool(false)), add("auto", nil)
	*in = false // the store must not alias the caller's pointer
	if err := s.SetLoginProtect(auto.ID, Bool(true)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetLoginProtect(auto.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetLoginProtect("svc_nope", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown service: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, FileName))
	if n := bytes.Count(data, []byte(`"login_protect"`)); n != 2 {
		t.Errorf("state.json has %d login_protect fields, want 2 (nil is omitted)", n)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]*bool{on.ID: Bool(true), off.ID: Bool(false), auto.ID: nil} {
		sv, err := s2.Service(id)
		if err != nil {
			t.Fatal(err)
		}
		got := sv.LoginProtect
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("%s: login_protect %v, want %v", sv.Name, got, want)
		}
		if got != nil {
			*got = !*got // a returned copy must not reach the store
		}
	}
	if sv, _ := s2.Service(on.ID); !*sv.LoginProtect {
		t.Error("Service returned an aliased LoginProtect")
	}
	if len(s2.Warnings()) != 0 {
		t.Errorf("unexpected warnings: %v", s2.Warnings())
	}
}

func TestLoginProtected(t *testing.T) {
	cases := []struct {
		port, target uint16
		p            *bool
		local        bool
		on, auto     bool
	}{
		{22, 22, nil, true, true, true},
		{3389, 3389, nil, true, true, true},
		{5900, 5900, nil, true, true, true},
		{5985, 5985, nil, true, true, true},
		{5986, 5986, nil, true, true, true},
		{7862, 7862, nil, true, false, true},
		{13389, 3389, nil, true, true, true},  // target port counts...
		{3389, 7862, nil, true, false, true},  // ...not the exposed port
		{3389, 3389, nil, false, false, true}, // other host protects itself
		{7862, 7862, Bool(true), false, true, false},
		{22, 22, Bool(false), true, false, false},
	}
	for _, c := range cases {
		sv := Service{Port: c.port, TargetPort: c.target, LoginProtect: c.p}
		if on, auto := sv.LoginProtected(c.local); on != c.on || auto != c.auto {
			t.Errorf("port %d -> %d, protect %v, local %v: on=%v auto=%v, want %v %v", c.port, c.target, c.p, c.local, on, auto, c.on, c.auto)
		}
	}
}

// A v2 state.json is migrated to v3 on Open: rewritten with the new
// version, the v2 file kept as the backup, nothing else changed.
func TestMigrateV2(t *testing.T) {
	s, dir := open(t)
	mustDevice(t, s, "pc", true)
	sv := mustService(t, s, "rdp", 3389)
	path := filepath.Join(dir, FileName)
	data, _ := os.ReadFile(path)
	v2 := downgrade(t, data, 2)
	if err := os.WriteFile(path, v2, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := Inspect(dir); r.StateErr != nil || r.SchemaOnDisk != 2 || len(r.ServiceList) != 1 {
		t.Fatalf("Inspect: err=%v schema=%d services=%d", r.StateErr, r.SchemaOnDisk, len(r.ServiceList))
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, v2) {
		t.Fatal("Inspect modified state.json")
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(s2.Warnings(), "\n"); !strings.Contains(w, "migrated") || !strings.Contains(w, "v2 to v12 (adds per-service login_protect, claims, endpoint and claim TTL, deleted-device tombstones, agent access tokens, control-token device and service allowlists, authorized folder apps, relay mode and listen settings, connect path (direct or enhanced), invitation purpose and approvals;") {
		t.Errorf("no migration warning: %q", w)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Contains(got, []byte(`"version": 12,`)) || !bytes.Contains(got, []byte(`"claim_ttl_minutes": 15`)) {
		t.Error("state.json not rewritten as v12")
	}
	if bak, _ := os.ReadFile(filepath.Join(dir, BackupName)); !bytes.Equal(bak, v2) {
		t.Error("backup is not the v2 file")
	}
	if got, err := s2.Service(sv.ID); err != nil || got.LoginProtect != nil || got.TargetPort != 3389 {
		t.Errorf("service after migration: %+v, %v", got, err)
	}
	if len(s2.Devices()) != 1 {
		t.Error("device lost in migration")
	}
	s3, err := Open(dir) // already v4: no second migration
	if err != nil {
		t.Fatal(err)
	}
	if len(s3.Warnings()) != 0 {
		t.Errorf("unexpected warnings on v4: %v", s3.Warnings())
	}
}

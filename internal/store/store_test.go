package store

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// randKey returns a random WireGuard-format key. Tests never print keys.
func randKey(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func open(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func mustDevice(t *testing.T, s *Store, name string, activate bool) Device {
	t.Helper()
	d, err := s.AddDevice(name)
	if err != nil {
		t.Fatalf("AddDevice(%q): %v", name, err)
	}
	if activate {
		if err := s.ActivateDevice(d.ID, randKey(t)); err != nil {
			t.Fatalf("ActivateDevice(%q): %v", name, err)
		}
	}
	d, _ = s.Device(d.ID)
	return d
}

func mustService(t *testing.T, s *Store, name string, port uint16) Service {
	t.Helper()
	sv, err := s.AddService(Service{Name: name, Port: port, Proto: TCP, TargetHost: "127.0.0.1", TargetPort: port})
	if err != nil {
		t.Fatalf("AddService(%q): %v", name, err)
	}
	return sv
}

func TestDefaults(t *testing.T) {
	s, dir := open(t)
	set := s.Settings()
	if set.MTU != 1412 || set.DeviceCIDR.String() != "10.66.66.0/24" || set.ServiceCIDR.String() != "10.66.67.0/24" || set.ListenPort == 0 {
		t.Errorf("unexpected defaults: %+v", set)
	}
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"version": 12`)) {
		t.Error("state.json lacks schema version")
	}
}

func TestDeviceAllocation(t *testing.T) {
	s, _ := open(t)
	a := mustDevice(t, s, "a", false)
	b := mustDevice(t, s, "b", true)
	if a.TunnelIP.String() != "10.66.66.2/32" || b.TunnelIP.String() != "10.66.66.3/32" {
		t.Fatalf("got %s, %s; want .2/32, .3/32 (.1 is the server)", a.TunnelIP, b.TunnelIP)
	}
	if a.Status != StatusPending || b.Status != StatusActive {
		t.Errorf("status a=%s b=%s", a.Status, b.Status)
	}
	// Revoked addresses are never reused.
	if err := s.RevokeDevice(a.ID); err != nil {
		t.Fatal(err)
	}
	c := mustDevice(t, s, "c", false)
	if c.TunnelIP.String() != "10.66.66.4/32" {
		t.Errorf("c got %s, want 10.66.66.4/32", c.TunnelIP)
	}
}

func TestAllocationExhaustion(t *testing.T) {
	s, _ := open(t)
	set := s.Settings()
	set.DeviceCIDR = netip.MustParsePrefix("10.66.66.0/29") // .2-.6 usable
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		d := mustDevice(t, s, fmt.Sprintf("d%d", i), false)
		if a := d.TunnelIP.Addr(); a == ServerIP(set.DeviceCIDR) || a.As4()[3] == 7 {
			t.Fatalf("allocated reserved address %s", a)
		}
	}
	if _, err := s.AddDevice("overflow"); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "taken by 5 existing device(s) (revoked ones included) and 0 deleted-device tombstone(s)") {
		t.Fatalf("want exhaustion error, got %v", err)
	}
	// Deleting does not free an address; the message counts tombstones.
	for _, d := range s.Devices()[:2] {
		if err := s.RevokeDevice(d.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DeleteDevice(d.ID); err != nil {
			t.Fatal(err)
		}
	}
	_, err := s.AddDevice("overflow")
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "no free tunnel address left in 10.66.66.0/29") ||
		!strings.Contains(err.Error(), "taken by 3 existing device(s) (revoked ones included) and 2 deleted-device tombstone(s)") ||
		!strings.Contains(err.Error(), "settings.device_cidr") {
		t.Fatalf("exhaustion with tombstones: %v", err)
	}
	// A wider range that still holds the old addresses makes room.
	set.DeviceCIDR = netip.MustParsePrefix("10.66.66.0/28")
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if d, err := s.AddDevice("overflow"); err != nil || d.TunnelIP.Addr().String() != "10.66.66.7" {
		t.Fatalf("after widening: %v %v", d.TunnelIP, err)
	}
}

func TestServiceAllocationAndExplicitIP(t *testing.T) {
	s, _ := open(t)
	a := mustService(t, s, "rdp", 3389)
	if a.VirtualIP.String() != "10.66.67.2" {
		t.Errorf("rdp got %s, want 10.66.67.2", a.VirtualIP)
	}
	bad := []netip.Addr{
		netip.MustParseAddr("10.66.67.1"),   // server
		netip.MustParseAddr("10.66.67.0"),   // network
		netip.MustParseAddr("10.66.67.255"), // broadcast
		netip.MustParseAddr("10.66.66.9"),   // device CIDR
		netip.MustParseAddr("192.168.210.248"),
		a.VirtualIP, // taken
	}
	for i, ip := range bad {
		_, err := s.AddService(Service{Name: fmt.Sprintf("x%d", i), VirtualIP: ip, Port: 22, Proto: TCP, TargetHost: "127.0.0.1", TargetPort: 22})
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("virtual IP %s accepted (err=%v)", ip, err)
		}
	}
	sv, err := s.AddService(Service{Name: "ssh", VirtualIP: netip.MustParseAddr("10.66.67.22"), Port: 22, Proto: TCP, TargetHost: "127.0.0.1", TargetPort: 22})
	if err != nil || sv.VirtualIP.String() != "10.66.67.22" {
		t.Fatalf("explicit IP: %v %s", err, sv.VirtualIP)
	}
}

func TestValidation(t *testing.T) {
	s, _ := open(t)
	mustDevice(t, s, "Phone", false)
	mustService(t, s, "RDP", 3389)
	if _, err := s.AddDevice("phone"); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate device name (case-insensitive) accepted: %v", err)
	}
	if _, err := s.AddDevice(" "); !errors.Is(err, ErrInvalid) {
		t.Errorf("blank device name accepted: %v", err)
	}
	if _, err := s.AddService(Service{Name: "rdp", Port: 1, Proto: TCP, TargetHost: "h", TargetPort: 1}); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate service name accepted: %v", err)
	}
	for _, sv := range []Service{
		{Name: "p0", Port: 0, Proto: TCP, TargetHost: "h", TargetPort: 1},
		{Name: "p1", Port: 1, Proto: "icmp", TargetHost: "h", TargetPort: 1},
		{Name: "p2", Port: 1, Proto: UDP, TargetHost: "", TargetPort: 1},
		{Name: "p3", Port: 1, Proto: UDP, TargetHost: "a b", TargetPort: 1},
		{Name: "p4", Port: 1, Proto: UDP, TargetHost: "h", TargetPort: 0},
	} {
		if _, err := s.AddService(sv); !errors.Is(err, ErrInvalid) {
			t.Errorf("invalid service %q accepted: %v", sv.Name, err)
		}
	}
	d := mustDevice(t, s, "pc", false)
	if err := s.ActivateDevice(d.ID, "not-a-key"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad public key accepted: %v", err)
	}
	other := mustDevice(t, s, "pc2", true)
	if err := s.ActivateDevice(d.ID, other.PublicKey); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate public key accepted: %v", err)
	}
	if err := s.ActivateDevice(other.ID, randKey(t)); !errors.Is(err, ErrInvalid) {
		t.Errorf("re-activating an active device accepted: %v", err)
	}
	set := s.Settings()
	set.ServiceCIDR = netip.MustParsePrefix("10.66.66.0/25")
	if err := s.UpdateSettings(set); !errors.Is(err, ErrInvalid) {
		t.Errorf("overlapping CIDRs accepted: %v", err)
	}
	set = s.Settings()
	set.ServiceCIDR = netip.MustParsePrefix("10.66.68.0/24") // would orphan existing service IPs
	if err := s.UpdateSettings(set); !errors.Is(err, ErrInvalid) {
		t.Errorf("CIDR change stranding services accepted: %v", err)
	}
	// Failed mutations leave the state unchanged.
	if got := len(s.Devices()); got != 3 {
		t.Errorf("devices = %d after failed mutations, want 3", got)
	}
	if s.Settings().ServiceCIDR.String() != "10.66.67.0/24" {
		t.Error("settings changed despite failed update")
	}
}

// Settings that the engine only applies on restart are validated when
// saved: invalid values are rejected and nothing is persisted.
func TestUpdateSettingsRejectsInvalid(t *testing.T) {
	s, dir := open(t)
	mustDevice(t, s, "pc", true)
	orig := s.Settings()
	bad := map[string]func(*Settings){
		"port 0":                 func(x *Settings) { x.ListenPort = 0 },
		"MTU too small":          func(x *Settings) { x.MTU = 1000 },
		"MTU too large":          func(x *Settings) { x.MTU = 9000 },
		"device host bits":       func(x *Settings) { x.DeviceCIDR = netip.MustParsePrefix("10.66.66.1/24") },
		"service range too big":  func(x *Settings) { x.ServiceCIDR = netip.MustParsePrefix("10.0.0.0/8") },
		"device range too small": func(x *Settings) { x.DeviceCIDR = netip.MustParsePrefix("10.66.66.0/31") },
		"IPv6 range":             func(x *Settings) { x.ServiceCIDR = netip.MustParsePrefix("fd00::/64") },
		"unset range":            func(x *Settings) { x.DeviceCIDR = netip.Prefix{} },
		"strands device IPs":     func(x *Settings) { x.DeviceCIDR = netip.MustParsePrefix("10.66.70.0/24") },
	}
	for name, mod := range bad {
		set := s.Settings()
		mod(&set)
		if err := s.UpdateSettings(set); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
		if s.Settings() != orig {
			t.Fatalf("%s: settings changed despite rejection", name)
		}
	}
	good := orig
	good.ListenPort, good.MTU = 51999, 1380
	if err := s.UpdateSettings(good); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Settings() != good {
		t.Fatalf("persisted settings = %+v, want %+v", s2.Settings(), good)
	}
}

func TestGrantsAndCascade(t *testing.T) {
	s, _ := open(t)
	d := mustDevice(t, s, "pc", true)
	rdp := mustService(t, s, "rdp", 3389)
	ssh := mustService(t, s, "ssh", 22)
	if err := s.AddGrant("dev_nope", rdp.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("grant to unknown device: %v", err)
	}
	if err := s.AddGrant(d.ID, "svc_nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("grant to unknown service: %v", err)
	}
	for _, sv := range []Service{rdp, ssh, rdp} { // duplicate is a no-op
		if err := s.AddGrant(d.ID, sv.ID); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.Grants()); n != 2 {
		t.Fatalf("grants = %d, want 2", n)
	}
	if err := s.DeleteService(rdp.ID); err != nil {
		t.Fatal(err)
	}
	g := s.Grants()
	if len(g) != 1 || g[0].ServiceID != ssh.ID {
		t.Fatalf("cascade failed: %+v", g)
	}
	if err := s.RemoveGrant(d.ID, ssh.ID); err != nil || len(s.Grants()) != 0 {
		t.Fatalf("RemoveGrant: %v, %d left", err, len(s.Grants()))
	}
	if err := s.DeleteService(rdp.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting a deleted service: %v", err)
	}
}

func TestAuthorized(t *testing.T) {
	s, _ := open(t)
	a := mustDevice(t, s, "A", true)
	b := mustDevice(t, s, "B", true)
	pending := mustDevice(t, s, "P", false)
	rdpA := mustService(t, s, "rdp-a", 3389)
	sshB := mustService(t, s, "ssh-b", 22)
	for _, g := range [][2]string{{a.ID, rdpA.ID}, {b.ID, sshB.ID}, {pending.ID, sshB.ID}} {
		if err := s.AddGrant(g[0], g[1]); err != nil {
			t.Fatal(err)
		}
	}
	ipA, ipB, ipP := a.TunnelIP.Addr(), b.TunnelIP.Addr(), pending.TunnelIP.Addr()

	id, sv, ok := s.Authorized(ipA, rdpA.VirtualIP, 3389, TCP)
	if !ok || id != a.ID || sv.ID != rdpA.ID || sv.TargetPort != 3389 {
		t.Fatalf("A->rdp-a denied or wrong: ok=%v id=%s svc=%s", ok, id, sv.ID)
	}
	if _, _, ok := s.Authorized(netip.AddrFrom16(ipA.As16()), rdpA.VirtualIP, 3389, TCP); !ok {
		t.Error("IPv4-mapped source not normalised")
	}
	deny := []struct {
		name  string
		src   netip.Addr
		dst   netip.Addr
		port  uint16
		proto Proto
	}{
		{"A->B's service (isolation)", ipA, sshB.VirtualIP, 22, TCP},
		{"B->A's service (isolation)", ipB, rdpA.VirtualIP, 3389, TCP},
		{"wrong port", ipA, rdpA.VirtualIP, 3390, TCP},
		{"wrong proto", ipA, rdpA.VirtualIP, 3389, UDP},
		{"unknown source", netip.MustParseAddr("10.66.66.200"), rdpA.VirtualIP, 3389, TCP},
		{"server address as source", ServerIP(s.Settings().DeviceCIDR), rdpA.VirtualIP, 3389, TCP},
		{"real LAN target", ipA, netip.MustParseAddr("192.168.210.248"), 3389, TCP},
		{"pending device", ipP, sshB.VirtualIP, 22, TCP},
	}
	for _, c := range deny {
		if _, _, ok := s.Authorized(c.src, c.dst, c.port, c.proto); ok {
			t.Errorf("%s: allowed", c.name)
		}
	}
	if _, _, ok := s.Authorized(ipB, sshB.VirtualIP, 22, TCP); !ok {
		t.Error("B->ssh-b denied")
	}
}

func TestRevokedDenied(t *testing.T) {
	s, _ := open(t)
	d := mustDevice(t, s, "pc", true)
	sv := mustService(t, s, "rdp", 3389)
	if err := s.AddGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.Authorized(d.TunnelIP.Addr(), sv.VirtualIP, 3389, TCP); !ok {
		t.Fatal("active device denied")
	}
	if err := s.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.Authorized(d.TunnelIP.Addr(), sv.VirtualIP, 3389, TCP); ok {
		t.Fatal("revoked device still authorized")
	}
	got, err := s.Device(d.ID)
	if err != nil {
		t.Fatal("revoked record was deleted")
	}
	if got.Status != StatusRevoked || got.RevokedAt == nil || got.PublicKey == "" {
		t.Errorf("revoked record: status=%s revoked_at=%v has_pubkey=%v", got.Status, got.RevokedAt, got.PublicKey != "")
	}
	if _, err := s.DevicePSK(d.ID); err == nil {
		t.Error("revoked device still has a PSK")
	}
	if err := s.RevokeDevice(d.ID); err != nil {
		t.Errorf("second revoke: %v", err)
	}
	if err := s.AddGrant(d.ID, sv.ID); !errors.Is(err, ErrInvalid) {
		t.Errorf("grant to revoked device accepted: %v", err)
	}
}

func TestRevokedNameReusable(t *testing.T) {
	s, dir := open(t)
	old := mustDevice(t, s, "phone", true)
	if _, err := s.AddDevice("Phone"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate of active name accepted: %v", err)
	}
	if err := s.RevokeDevice(old.ID); err != nil {
		t.Fatal(err)
	}
	repl := mustDevice(t, s, "phone", true)
	if repl.TunnelIP == old.TunnelIP {
		t.Error("revoked tunnel IP was reused")
	}
	if err := s.ActivateDevice(mustDevice(t, s, "tablet", false).ID, old.PublicKey); !errors.Is(err, ErrInvalid) {
		t.Errorf("revoked device's public key reused: %v", err)
	}
	if _, err := s.AddDevice("PHONE"); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate of replacement name accepted: %v", err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("reload with revoked+active same name: %v", err)
	}
}

func TestSaveReloadRoundTrip(t *testing.T) {
	s, dir := open(t)
	d := mustDevice(t, s, "pc", true)
	sv := mustService(t, s, "rdp", 3389)
	if err := s.AddGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(r.Settings()) != fmt.Sprint(s.Settings()) {
		t.Error("settings differ after reload")
	}
	rd, err := r.Device(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rd.Name != d.Name || rd.TunnelIP != d.TunnelIP || rd.PublicKey != d.PublicKey || rd.Status != d.Status || !rd.CreatedAt.Equal(d.CreatedAt) {
		t.Error("device differs after reload (values not printed)")
	}
	rs, err := r.Service(sv.ID)
	if err != nil || rs != sv {
		t.Errorf("service differs after reload: %v", err)
	}
	if _, _, ok := r.Authorized(d.TunnelIP.Addr(), sv.VirtualIP, 3389, TCP); !ok {
		t.Error("grant lost after reload")
	}

	// Exactly one backup, holding the previous version; no temp files left.
	bak, err := os.ReadFile(filepath.Join(dir, BackupName))
	if err != nil {
		t.Fatalf("no backup: %v", err)
	}
	if bytes.Contains(bak, []byte(`"device_id"`)) {
		t.Error("backup should be the state before the last save (no grant yet)")
	}
	p1, err1 := s.DevicePSK(d.ID)
	p2, err2 := r.DevicePSK(d.ID)
	if err1 != nil || err2 != nil || p1 != p2 || p1.IsZero() {
		t.Error("PSK differs after reload (values not printed)")
	}
	if r.ServerPublicKey() != s.ServerPublicKey() || r.ServerPrivateKey() != s.ServerPrivateKey() {
		t.Error("server key differs after reload (values not printed)")
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	want := []string{SecretsFile, SecretsBackupName, FileName, BackupName}
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("data dir contains %v, want only %v", names, want)
	}
}

func TestCorruptFileNotOverwritten(t *testing.T) {
	const okHead = `{"version":2,"server_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","settings":{"listen_port":51888,"mtu":1412,"device_cidr":"10.66.66.0/24","service_cidr":"10.66.67.0/24"}`
	cases := map[string]struct {
		content string
		want    error
	}{
		"garbage":       {"{not json", ErrCorrupt},
		"no version":    {`{"settings":{}}`, ErrCorrupt},
		"future":        {`{"version": 119}`, ErrSchema},
		"v1":            {`{"version":1,"settings":{}}`, ErrSchema},
		"no server key": {`{"version":2,"settings":{"listen_port":51888,"mtu":1412,"device_cidr":"10.66.66.0/24","service_cidr":"10.66.67.0/24"}}`, ErrCorrupt},
		"stray psk":     {okHead + `,"devices":[{"id":"dev_1","name":"x","tunnel_ip":"10.66.66.2/32","status":"pending","psk":"x","created_at":"2026-01-01T00:00:00Z"}]}`, ErrCorrupt},
		"bad grant":     {okHead + `,"grants":[{"device_id":"dev_x","service_id":"svc_y"}]}`, ErrCorrupt},
		"server addr":   {okHead + `,"devices":[{"id":"dev_1","name":"x","tunnel_ip":"10.66.66.1/32","status":"pending","created_at":"2026-01-01T00:00:00Z"}]}`, ErrCorrupt},
		// login_protect: not defined in v2; only a JSON bool or null in v3.
		"v2 login_protect": {okHead + `,"services":[` + svcJSON(`"login_protect":true`) + `]}`, ErrCorrupt},
		"lp string":        {okHeadV3 + `,"services":[` + svcJSON(`"login_protect":"yes"`) + `]}`, ErrCorrupt},
		"lp number":        {okHeadV3 + `,"services":[` + svcJSON(`"login_protect":1`) + `]}`, ErrCorrupt},
		"lp misspelled":    {okHeadV3 + `,"services":[` + svcJSON(`"loginprotect":true`) + `]}`, ErrCorrupt},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, FileName)
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Open(dir)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "untouched") {
				t.Errorf("error not clear enough: %v", err)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.content {
				t.Error("corrupt file was modified")
			}
			for _, n := range []string{BackupName, SecretsFile} {
				if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
					t.Errorf("%s written for a corrupt state file", n)
				}
			}
		})
	}
}

func TestMissingMainWithBackupRefuses(t *testing.T) {
	s, dir := open(t)
	mustDevice(t, s, "pc", false) // creates a .bak
	if err := os.Remove(filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("opened with state.json missing but backup present")
	}
}

// A random public key can contain "psk". Check JSON member names at
// every depth separately from the raw secret-value checks below.
func hasSecretField(t *testing.T, data []byte) bool {
	t.Helper()
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal("invalid state JSON")
	}
	var visit func(any) bool
	visit = func(value any) bool {
		switch v := value.(type) {
		case map[string]any:
			for name, child := range v {
				key := strings.ToLower(name)
				if strings.Contains(key, "private") || strings.Contains(key, "psk") || strings.Contains(key, "preshared") || visit(child) {
					return true
				}
			}
		case []any:
			for _, child := range v {
				if visit(child) {
					return true
				}
			}
		}
		return false
	}
	return visit(doc)
}

func TestSecretFieldNamesAreDistinctFromPublicValues(t *testing.T) {
	if hasSecretField(t, []byte(`{"public_key":"PSKinsidePublicData"}`)) || !hasSecretField(t, []byte(`{"rows":[{"device_PsK":"redacted"}]}`)) || !hasSecretField(t, []byte(`{"key":{"private_key":0}}`)) {
		t.Fatal("secret field detection")
	}
}

func TestNoSecretsInState(t *testing.T) {
	s, dir := open(t)
	d := mustDevice(t, s, "pc", true)
	psk, err := s.DevicePSK(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	priv := s.ServerPrivateKey()
	pskB64, privB64 := psk.AppendBase64(nil), priv.AppendBase64(nil)
	for _, n := range []string{FileName, BackupName, SecretsFile, SecretsBackupName} {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, pskB64) || bytes.Contains(data, privB64) || bytes.Contains(data, psk[:]) || bytes.Contains(data, priv[:]) {
			t.Errorf("%s contains key material in the clear (value not printed)", n)
		}
	}
	data, _ := os.ReadFile(filepath.Join(dir, FileName))
	if hasSecretField(t, data) {
		t.Error("state.json mentions a private key or PSK field")
	}
	if !bytes.Contains(data, []byte(s.ServerPublicKey().String())) {
		t.Error("state.json does not record the server public key")
	}
	out := fmt.Sprintf("%v %+v %#v %v %v", d, s.Devices(), psk, priv, s)
	if bytes.Contains([]byte(out), pskB64) || bytes.Contains([]byte(out), privB64) {
		t.Fatal("key leaked through fmt (value not printed)")
	}
	clear(pskB64)
	clear(privB64)
}

func TestConcurrentAdds(t *testing.T) {
	s, dir := open(t)
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.AddDevice(fmt.Sprintf("dev%d", i)); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[netip.Prefix]bool{}
	for _, d := range r.Devices() {
		if seen[d.TunnelIP] {
			t.Errorf("duplicate tunnel IP %s", d.TunnelIP)
		}
		seen[d.TunnelIP] = true
	}
	if len(seen) != n {
		t.Errorf("reloaded %d devices, want %d", len(seen), n)
	}
}

// withoutRelaySettings strips schema v9+ relay keys so a current state.json
// can be rewritten as an older schema for migration tests.
func withoutRelaySettings(data []byte) []byte {
	// Fixtures predating relay settings also predate invitation purposes.
	out := regexp.MustCompile(`"purpose": "[a-z]+",\s*`).ReplaceAll(data, nil)
	for _, pat := range []string{
		`,\n\s*"relay_mode":\s*"[^"]*"`,
		`,\n\s*"relay_listen":\s*"[^"]*"`,
		`,\n\s*"relay_url":\s*"[^"]*"`,
		`,\n\s*"relay_spki_sha256":\s*"[^"]*"`,
	} {
		out = regexp.MustCompile(pat).ReplaceAll(out, nil)
	}
	return out
}

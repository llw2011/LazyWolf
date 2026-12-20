package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"lazywolf/internal/keys"
	"lazywolf/internal/secret"
)

// Without DPAPI (non-Windows CI), substitute an obviously-fake, test-only
// sealer so the store logic can still be tested. On Windows the real DPAPI
// is used. Production code has no such fallback.
func init() {
	if secret.Supported() {
		return
	}
	const magic = "TEST-ONLY-NOT-ENCRYPTED:"
	seal = func(p []byte, label string) ([]byte, error) {
		out := []byte(magic + label + ":")
		for _, c := range p {
			out = append(out, c^0x5a) // keeps plaintext out of the file for leak checks
		}
		return out, nil
	}
	unseal = func(b []byte, label string) ([]byte, error) {
		h := []byte(magic + label + ":")
		if !bytes.HasPrefix(b, h) {
			return nil, errors.New("fake unseal: bad blob")
		}
		out := slices.Clone(b[len(h):])
		for i := range out {
			out[i] ^= 0x5a
		}
		return out, nil
	}
}

func setHook(t *testing.T, fn func(string) error) {
	t.Helper()
	old := afterFirstWrite
	afterFirstWrite = fn
	t.Cleanup(func() { afterFirstWrite = old })
}

var errCrash = errors.New("simulated crash")

func crashAfter(file string) func(string) error {
	return func(f string) error {
		if f == file {
			return errCrash
		}
		return nil
	}
}

// diskVault decrypts secrets.dpapi as it is on disk.
func diskVault(t *testing.T, dir string) vault {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join(dir, SecretsFile))
	if err != nil {
		t.Fatal(err)
	}
	v, err := openVault(blob)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.wipe)
	return v
}

func snapshot(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	m := map[string][]byte{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		m[e.Name()] = b
	}
	return m
}

func sameFiles(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !bytes.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

func hasWarning(s *Store, sub string) bool {
	return slices.ContainsFunc(s.Warnings(), func(w string) bool { return strings.Contains(w, sub) })
}

func TestServerKeyGeneratedOnce(t *testing.T) {
	s, dir := open(t)
	pub := s.ServerPublicKey()
	priv := s.ServerPrivateKey()
	defer priv.Zero()
	if pub.IsZero() || priv.IsZero() {
		t.Fatal("no server key generated")
	}
	if d, err := priv.PublicKey(); err != nil || d != pub {
		t.Fatal("server public key does not derive from the private key")
	}
	if priv[0]&7 != 0 || priv[31]&0xc0 != 0x40 {
		t.Error("server private key not clamped like wg genkey")
	}
	if !hasWarning(s, "generated a new server key") {
		t.Error("first start not reported")
	}
	for range 2 {
		r, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if r.ServerPublicKey() != pub || r.ServerPrivateKey() != priv {
			t.Fatal("server key changed on restart")
		}
		if len(r.Warnings()) != 0 {
			t.Errorf("unexpected warnings on a clean restart: %v", r.Warnings())
		}
	}
}

// Every situation where the server key is in doubt must stop Open and must
// not touch any file (in particular: no new key).
func TestServerKeyNeverRegenerated(t *testing.T) {
	setup := func(t *testing.T) (string, *Store) {
		s, dir := open(t)
		mustDevice(t, s, "pc", true)
		return dir, s
	}
	cases := map[string]func(t *testing.T, dir string){
		"secrets undecryptable": func(t *testing.T, dir string) {
			p := filepath.Join(dir, SecretsFile)
			b, _ := os.ReadFile(p)
			b[len(b)/2] ^= 0xff
			os.WriteFile(p, b, 0o600)
		},
		"secrets garbage": func(t *testing.T, dir string) {
			os.WriteFile(filepath.Join(dir, SecretsFile), []byte("garbage"), 0o600)
		},
		"secrets missing": func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, SecretsFile))
		},
		"secrets missing, no backup either": func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, SecretsFile))
			os.Remove(filepath.Join(dir, SecretsBackupName))
		},
		"secrets from another installation": func(t *testing.T, dir string) {
			_, other := open(t)
			b, _ := os.ReadFile(filepath.Join(other, SecretsFile))
			os.WriteFile(filepath.Join(dir, SecretsFile), b, 0o600)
		},
		"secrets without server key": func(t *testing.T, dir string) {
			dv := diskVault(t, dir)
			v := dv.clone()
			v.server.Zero()
			v.hasServer = false
			(&Store{dir: dir}).saveSecrets(&v)
		},
		"state missing, secrets hold device keys": func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, FileName))
			os.Remove(filepath.Join(dir, BackupName))
		},
	}
	for name, mangle := range cases {
		t.Run(name, func(t *testing.T) {
			dir, _ := setup(t)
			mangle(t, dir)
			before := snapshot(t, dir)
			s, err := Open(dir)
			if err == nil {
				s.Close()
				t.Fatal("Open succeeded")
			}
			if !errors.Is(err, ErrSecrets) {
				t.Errorf("want ErrSecrets, got %v", err)
			}
			if !strings.Contains(err.Error(), "will not") && !strings.Contains(err.Error(), "refusing") {
				t.Errorf("error does not say the key is kept: %v", err)
			}
			if strings.Contains(err.Error(), "..") {
				t.Errorf("error has a double period: %v", err)
			}
			if !sameFiles(before, snapshot(t, dir)) {
				t.Error("files were modified")
			}
		})
	}
}

// A crash after secrets.dpapi but before state.json on the very first start
// leaves a key-only secrets file; the next start adopts that key.
func TestFirstStartCrashAdoptsKey(t *testing.T) {
	dir := t.TempDir()
	setHook(t, crashAfter(SecretsFile))
	if _, err := Open(dir); !errors.Is(err, errCrash) {
		t.Fatalf("want simulated crash, got %v", err)
	}
	afterFirstWrite = func(string) error { return nil }
	v := diskVault(t, dir)
	want, _ := v.server.PublicKey()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.ServerPublicKey() != want {
		t.Error("key from the interrupted first start was not adopted")
	}
	if !hasWarning(s, "adopted") {
		t.Error("adoption not reported")
	}
}

func TestPSKLifecycle(t *testing.T) {
	s, dir := open(t)
	a := mustDevice(t, s, "a", false)
	b := mustDevice(t, s, "b", true)
	pa, err := s.DevicePSK(a.ID)
	if err != nil || pa.IsZero() {
		t.Fatalf("pending device has no PSK: %v", err)
	}
	pb, _ := s.DevicePSK(b.ID)
	if pa == pb {
		t.Fatal("two devices share a PSK")
	}
	if v := diskVault(t, dir); v.psks[a.ID] != pa || v.psks[b.ID] != pb {
		t.Fatal("PSKs not persisted in secrets.dpapi")
	}
	if err := s.RevokeDevice(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := diskVault(t, dir).psks[a.ID]; ok {
		t.Fatal("revoke did not delete the PSK from secrets.dpapi on disk")
	}
	if _, ok := diskVault(t, dir).psks[b.ID]; !ok {
		t.Fatal("revoke removed another device's PSK")
	}
	if _, err := s.DevicePSK(a.ID); err == nil {
		t.Fatal("revoked device still yields a PSK")
	}
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Warnings()) != 0 {
		t.Errorf("warnings after a clean revoke: %v", r.Warnings())
	}
	pa.Zero()
	pb.Zero()
}

// Crash between the two writes of AddDevice (secrets written, state not):
// the next start finds an orphan PSK and deletes it.
func TestCrashDuringAdd(t *testing.T) {
	s, dir := open(t)
	keep := mustDevice(t, s, "keep", true)
	setHook(t, crashAfter(SecretsFile))
	_, err := s.AddDevice("lost")
	var uncertain *SecretsWriteUncertainError
	var committed *CommittedError
	if !errors.Is(err, errCrash) || !errors.As(err, &uncertain) || errors.As(err, &committed) {
		t.Fatalf("want uncertain secrets write wrapping simulated crash, got %v", err)
	}
	if n := len(diskVault(t, dir).psks); n != 2 {
		t.Fatalf("expected the new PSK on disk before state.json (got %d PSKs)", n)
	}
	afterFirstWrite = func(string) error { return nil }

	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Devices()) != 1 {
		t.Fatal("half-added device appeared in state")
	}
	if !hasWarning(r, "orphan") {
		t.Error("orphan removal not reported")
	}
	v := diskVault(t, dir)
	if _, ok := v.psks[keep.ID]; len(v.psks) != 1 || !ok {
		t.Error("orphan PSK not deleted from disk, or the live PSK was lost")
	}
	if _, err := r.DevicePSK(keep.ID); err != nil {
		t.Error(err)
	}
	if again, _ := Open(dir); len(again.Warnings()) != 0 {
		t.Errorf("cleanup was not persisted: %v", again.Warnings())
	}

	// The in-process store also recovers: its next secrets write drops the
	// orphan even before a restart.
	if _, err := s.AddDevice("next"); err != nil {
		t.Fatal(err)
	}
	if n := len(diskVault(t, dir).psks); n != 2 {
		t.Errorf("dirty secrets not rewritten after a failed add (%d PSKs)", n)
	}
}

// Crash between the two writes of RevokeDevice (state written, secrets
// not): the revoked device's PSK is an orphan, deleted at the next start.
func TestCrashDuringRevoke(t *testing.T) {
	s, dir := open(t)
	d := mustDevice(t, s, "pc", true)
	other := mustDevice(t, s, "other", true)
	setHook(t, crashAfter(FileName))
	err := s.RevokeDevice(d.ID)
	var committed *CommittedError
	if !errors.Is(err, errCrash) || !errors.As(err, &committed) {
		t.Fatalf("want committed error wrapping simulated crash, got %v", err)
	}
	if got, _ := s.Device(d.ID); got.Status != StatusRevoked {
		t.Fatal("committed error did not preserve published revocation")
	}
	if _, ok := diskVault(t, dir).psks[d.ID]; !ok {
		t.Fatal("expected the PSK still on disk after the state write")
	}
	afterFirstWrite = func(string) error { return nil }

	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Device(d.ID); got.Status != StatusRevoked {
		t.Fatal("revoke lost: state.json is the commit point")
	}
	if !hasWarning(r, "orphan") {
		t.Error("orphan removal not reported")
	}
	v := diskVault(t, dir)
	if _, ok := v.psks[d.ID]; ok {
		t.Error("revoked device's PSK not deleted at start")
	}
	if _, ok := v.psks[other.ID]; !ok {
		t.Error("other device's PSK lost")
	}
}

// A live device without a PSK (e.g. an older secrets.dpapi restored) is
// reported, gets no config, is not auto-revoked and can be revoked.
func TestMissingPSKInconsistent(t *testing.T) {
	s, dir := open(t)
	sv := mustService(t, s, "rdp", 3389)
	oldSecrets, _ := os.ReadFile(filepath.Join(dir, SecretsFile)) // server key only
	a := mustDevice(t, s, "a", true)
	b := mustDevice(t, s, "b", false)
	if err := s.AddGrant(a.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, SecretsFile), oldSecrets, 0o600)

	rep := Inspect(dir)
	if len(rep.MissingPSK) != 2 || !rep.ServerKeyMatches || rep.SecretsErr != nil {
		t.Fatalf("Inspect: missing=%d matches=%v err=%v", len(rep.MissingPSK), rep.ServerKeyMatches, rep.SecretsErr)
	}

	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []Device{a, b} {
		if !r.Inconsistent(d.ID) || !hasWarning(r, d.ID) {
			t.Errorf("device %s not marked inconsistent", d.Name)
		}
		if _, err := r.DevicePSK(d.ID); !errors.Is(err, ErrInconsistent) {
			t.Errorf("DevicePSK(%s): want ErrInconsistent, got %v", d.Name, err)
		}
		if got, _ := r.Device(d.ID); got.Status == StatusRevoked {
			t.Errorf("device %s was auto-revoked", d.Name)
		}
	}
	if len(diskVault(t, dir).psks) != 0 {
		t.Error("a PSK was invented")
	}
	if _, _, ok := r.Authorized(a.TunnelIP.Addr(), sv.VirtualIP, 3389, TCP); ok {
		t.Error("device without PSK authorized")
	}
	if err := r.ActivateDevice(b.ID, randKey(t)); !errors.Is(err, ErrInconsistent) {
		t.Errorf("activation of device without PSK: %v", err)
	}
	// Unrelated changes still work and do not trip the invariant.
	if _, err := r.AddDevice("c"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []Device{a, b} {
		if err := r.RevokeDevice(d.ID); err != nil {
			t.Fatal(err)
		}
		if r.Inconsistent(d.ID) {
			t.Error("revoked device still marked inconsistent")
		}
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Warnings()) != 0 {
		t.Errorf("still inconsistent after revoking: %v", again.Warnings())
	}
}

func TestInspect(t *testing.T) {
	dir := t.TempDir()
	if r := Inspect(dir); r.StatePresent || r.SecretsPresent {
		t.Fatal("empty dir reported files")
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustDevice(t, s, "pc", true)
	before := snapshot(t, dir)
	r := Inspect(dir)
	if !r.StatePresent || r.StateErr != nil || !r.SecretsPresent || r.SecretsErr != nil ||
		!r.ServerKeyPresent || !r.ServerKeyMatches || r.ServerPublicKey != s.ServerPublicKey().String() ||
		r.OrphanPSKs != 0 || len(r.MissingPSK) != 0 {
		t.Errorf("unexpected report for a healthy dir: %+v", r)
	}
	if !sameFiles(before, snapshot(t, dir)) {
		t.Error("Inspect modified files")
	}
	p := filepath.Join(dir, SecretsFile)
	b, _ := os.ReadFile(p)
	b[len(b)/2] ^= 0xff
	os.WriteFile(p, b, 0o600)
	if r := Inspect(dir); r.SecretsErr == nil || r.ServerKeyPresent {
		t.Error("tampered secrets reported as decrypting")
	}
}

func TestVaultEncodeRoundTrip(t *testing.T) {
	k, _ := keys.NewPrivateKey()
	v := vault{server: k, hasServer: true, psks: map[string]keys.PresharedKey{}}
	for _, id := range []string{"dev_b", "dev_a"} {
		p, _ := keys.NewPresharedKey()
		v.psks[id] = p
	}
	plain := v.encode()
	got, err := decodeVault(plain)
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !got.equal(&v) || !got.hasServer {
		t.Fatal("vault round trip mismatch")
	}
	empty := vault{psks: map[string]keys.PresharedKey{}}
	plain = empty.encode()
	if got, err := decodeVault(plain); err != nil || got.hasServer || len(got.psks) != 0 {
		t.Fatalf("empty vault round trip: %v", err)
	}
	for _, bad := range []string{`{"version":3,"psks":{}}`, `{"version":1,"psks":{},"admin_password":"$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA"}`, `{"version":2,"psks":{},"admin_password":"plain"}`, `{"version":1,"server_private_key":"AAAA"}`, `{"version":1,"psks":{"d":"AAAA"}}`, `nope`} {
		if _, err := decodeVault([]byte(bad)); !errors.Is(err, ErrSecrets) {
			t.Errorf("bad vault accepted: %v", err)
		}
	}
	v.wipe()
	if !v.server.IsZero() || len(v.psks) != 0 {
		t.Error("wipe incomplete")
	}
}

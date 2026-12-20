package store

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/auth"
)

var cheapParams = auth.Params{Memory: 64, Time: 1, Threads: 1}

func TestAdminPassword(t *testing.T) {
	s, dir := open(t)
	if s.HasAdminPassword() || Inspect(dir).AdminPasswordSet {
		t.Fatal("fresh store has an admin password")
	}
	pw := []byte("admin password 123")
	h, err := auth.Hash(pw, cheapParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdminPasswordHash("plain text"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed hash: %v", err)
	}
	if err := s.SetAdminPasswordHash(h); err != nil {
		t.Fatal(err)
	}
	if v := diskVault(t, dir); v.admin != h {
		t.Fatal("hash not in secrets.dpapi")
	}
	for _, f := range []string{FileName, SecretsFile} {
		data, _ := os.ReadFile(filepath.Join(dir, f))
		if bytes.Contains(data, pw) || bytes.Contains(data, []byte("argon2id")) {
			t.Fatalf("%s holds the password or a readable hash", f)
		}
	}
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if ok, _ := auth.Verify(s2.AdminPasswordHash(), pw); !ok {
		t.Fatal("password lost on reopen")
	}
	if !Inspect(dir).AdminPasswordSet {
		t.Fatal("Inspect: admin password not reported")
	}
}

func TestAdminPasswordSecretsFirstUncertain(t *testing.T) {
	for _, scenario := range []string{"secrets_before_replace", "secrets_after_replace", "after_secrets", "state_write"} {
		t.Run(scenario, func(t *testing.T) {
			s, dir := open(t)
			oldPW, newPW := []byte("isolated old passphrase"), []byte("isolated new passphrase")
			oldHash, err := auth.Hash(oldPW, cheapParams)
			if err != nil {
				t.Fatal(err)
			}
			newHash, err := auth.Hash(newPW, cheapParams)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.SetAdminPasswordHash(oldHash); err != nil {
				t.Fatal(err)
			}
			oldHook, oldSecretsHook := afterFirstWrite, afterSecretsWrite
			t.Cleanup(func() { afterFirstWrite, afterSecretsWrite = oldHook, oldSecretsHook })
			var blocked string
			switch scenario {
			case "secrets_before_replace":
				blocked = filepath.Join(dir, SecretsFile)
			case "secrets_after_replace":
				afterSecretsWrite = func() error { return errCrash }
			case "after_secrets":
				afterFirstWrite = crashAfter(SecretsFile)
			case "state_write":
				blocked = filepath.Join(dir, FileName)
			}
			if blocked != "" {
				if err := os.Rename(blocked, blocked+".test-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(blocked, 0700); err != nil {
					t.Fatal(err)
				}
			}
			err = s.SetAdminPasswordHash(newHash)
			var uncertain *SecretsWriteUncertainError
			var committed *CommittedError
			if err == nil || !errors.As(err, &uncertain) || errors.As(err, &committed) {
				t.Fatalf("expected only uncertain, got %v", err)
			}
			if (scenario == "secrets_after_replace" || scenario == "after_secrets") && !errors.Is(err, errCrash) {
				t.Fatal("underlying error was lost")
			}
			if strings.Contains(err.Error(), string(oldPW)) || strings.Contains(err.Error(), string(newPW)) || strings.Contains(err.Error(), newHash) {
				t.Fatal("error leaked password or hash")
			}
			if s.AdminPasswordHash() != oldHash {
				t.Fatal("failed mutation was unexpectedly published in memory")
			}
			if blocked != "" {
				if err := os.Remove(blocked); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(blocked+".test-original", blocked); err != nil {
					t.Fatal(err)
				}
			}
			afterFirstWrite, afterSecretsWrite = oldHook, oldSecretsHook
			for _, filename := range []string{FileName, SecretsFile} {
				b, err := os.ReadFile(filepath.Join(dir, filename))
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(b, oldPW) || bytes.Contains(b, newPW) || bytes.Contains(b, []byte(newHash)) {
					t.Fatal("password or hash found in persisted data")
				}
			}
			s.Close()
			reopened, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			want := newPW
			if scenario == "secrets_before_replace" {
				want = oldPW
			}
			if ok, err := auth.Verify(reopened.AdminPasswordHash(), want); err != nil || !ok {
				t.Fatalf("unexpected reopened password in %s", scenario)
			}
		})
	}
}

// A v1 secrets.dpapi (no admin field) opens unchanged and is rewritten as
// v2 on the next secrets write.
func TestSecretsV1Accepted(t *testing.T) {
	s, dir := open(t)
	mustDevice(t, s, "laptop", true)
	s.Close()
	v := diskVault(t, dir)
	plain := v.encode()
	defer clear(plain)
	v1 := bytes.Replace(plain, []byte(`{"version":2,`), []byte(`{"version":1,`), 1)
	if bytes.Equal(v1, plain) {
		t.Fatal("version field not found")
	}
	blob, err := seal(v1, sealLabel)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SecretsFile), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("v1 secrets refused: %v", err)
	}
	defer s2.Close()
	if s2.HasAdminPassword() || len(s2.Devices()) != 1 {
		t.Fatal("v1 content misread")
	}
	h, _ := auth.Hash([]byte("admin password 123"), cheapParams)
	if err := s2.SetAdminPasswordHash(h); err != nil {
		t.Fatal(err)
	}
	if d := diskVault(t, dir); d.admin != h || len(d.psks) != 1 || !d.hasServer {
		t.Fatal("v2 rewrite lost content")
	}
}

func TestRenameAndUpdate(t *testing.T) {
	s, _ := open(t)
	a := mustDevice(t, s, "a", false)
	mustDevice(t, s, "b", false)
	if err := s.RenameDevice(a.ID, "phone"); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Device(a.ID); d.Name != "phone" {
		t.Fatal("not renamed")
	}
	if err := s.RenameDevice(a.ID, "b"); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if err := s.RenameDevice("dev_x", "c"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
	sv := mustService(t, s, "web", 8080)
	g := s.Generation()
	up := sv
	up.VirtualIP = netip.Addr{} // keep the current address
	up.TargetPort, up.LoginProtect = 9090, Bool(true)
	got, err := s.UpdateService(up)
	if err != nil {
		t.Fatal(err)
	}
	if got.VirtualIP != sv.VirtualIP || got.TargetPort != 9090 || got.LoginProtect == nil || !*got.LoginProtect || s.Generation() == g {
		t.Fatalf("update: %+v", got)
	}
	up.Proto = "icmp"
	if _, err := s.UpdateService(up); err == nil {
		t.Fatal("invalid proto accepted")
	}
	up.ID = "svc_x"
	if _, err := s.UpdateService(up); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown service: %v", err)
	}
}

func TestSetAdminPasswordHashIfUnset(t *testing.T) {
	s, _ := open(t)
	first, err := auth.Hash([]byte("admin password 123"), cheapParams)
	if err != nil {
		t.Fatal(err)
	}
	second, err := auth.Hash([]byte("other password 456"), cheapParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdminPasswordHashIfUnset(first); err != nil {
		t.Fatal(err)
	}
	if s.AdminPasswordHash() != first {
		t.Fatal("first hash not stored")
	}
	if err := s.SetAdminPasswordHashIfUnset(second); !errors.Is(err, ErrAdminPasswordSet) {
		t.Fatalf("want ErrAdminPasswordSet, got %v", err)
	}
	if s.AdminPasswordHash() != first {
		t.Fatal("existing password was replaced")
	}
}

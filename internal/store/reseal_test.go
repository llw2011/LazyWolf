package store

import (
	"os"
	"path/filepath"
	"testing"

	"lazywolf/internal/secret"
)

func TestResealMachine(t *testing.T) {
	if !secret.Supported() {
		t.Skip("no DPAPI")
	}
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub := s.ServerPublicKey()
	s.Close()

	userBlob, err := secret.Protect([]byte(`{"version":2,"server_private_key":null,"psks":{}}`), sealLabel)
	if err != nil {
		t.Fatal(err)
	}
	// Replace with a user-scoped blob of the real vault by re-reading via Unprotect after ProtectMachine path:
	// Open already wrote machine-scope. Re-seal from a user-scope copy of current secrets.
	cur, err := os.ReadFile(filepath.Join(dir, SecretsFile))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := secret.Unprotect(cur, sealLabel)
	if err != nil {
		t.Fatal(err)
	}
	userBlob, err = secret.Protect(plain, sealLabel)
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SecretsFile), userBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ResealMachine(dir); err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, SecretsFile+".bak-before-machine-*"))
	if len(matches) == 0 {
		t.Fatal("expected before-machine backup")
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.ServerPublicKey() != pub {
		t.Fatal("server key changed during reseal")
	}
	_ = userBlob
}

func TestResealMachineMissing(t *testing.T) {
	if !secret.Supported() {
		t.Skip("no DPAPI")
	}
	if err := ResealMachine(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

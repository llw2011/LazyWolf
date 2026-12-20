package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"lazywolf/internal/paths"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
)

func TestDoctorSecretACLInheritedFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "synthetic")
	if err := paths.Ensure(dir); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	doctorSecretACL(&out, dir, paths.CheckFileAccess)
	if out.Len() != 0 {
		t.Fatal("empty data directory produced an ACL finding")
	}
	for _, name := range []string{
		store.SecretsFile, store.SecretsBackupName, "secrets.dpapi.bak-before-machine-20261216-121314",
		tlscert.KeyFile, tlscert.KeyBackupPrefix + "20261216-121314", tlscert.KeyBackupPrefix + "before-machine-20261216-121314",
		tlscert.KeyFile + ".tmp-reseal", "console-tls.crt", "unrelated",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before := tree(t, dir)
	doctorSecretACL(&out, dir, paths.CheckFileAccess)
	if !reflect.DeepEqual(before, tree(t, dir)) {
		t.Fatal("ACL diagnosis modified the data directory")
	}
	got := out.String()
	for _, want := range []string{
		"secrets.dpapi ACL: restricted (1)", "secrets.dpapi backups and copies ACL: restricted (2)",
		"console-tls.key.dpapi ACL: restricted (1)", "console TLS key backups and copies ACL: restricted (3)",
	} {
		if !strings.Contains(got, want) || strings.Contains(got, "[warn]") {
			t.Fatalf("unexpected ACL summary: %s", got)
		}
	}
}

func TestDoctorSecretACLWarnings(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{store.SecretsFile, store.SecretsBackupName, "Secrets.dpapi.private-copy", "secrets.dpapi.tmp-rotated", "unrelated"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "secrets.dpapi.private-directory"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	doctorSecretACL(&out, dir, func(path string) (bool, error) {
		switch filepath.Base(path) {
		case store.SecretsFile, store.SecretsBackupName:
			return false, nil
		case "Secrets.dpapi.private-copy":
			return false, &fs.PathError{Path: path, Err: fs.ErrPermission}
		case "secrets.dpapi.tmp-rotated":
			return false, &fs.PathError{Path: path, Err: fs.ErrNotExist}
		default:
			t.Fatal("unexpected file or directory inspected")
			return false, nil
		}
	})
	got := out.String()
	if strings.Contains(got, dir) || strings.Contains(got, "private-") || strings.Contains(got, "ACL: restricted") {
		t.Fatal("warning included private data or reported restricted permissions")
	}
	for _, want := range []string{"[warn] secrets.dpapi ACL: review permissions on 1", "backups and copies ACL: review permissions on 1", "cannot verify 2", "can decrypt machine-protected data"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
}

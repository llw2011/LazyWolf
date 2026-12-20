package clientserviceid

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManagedRequiresActivationAndExactID(t *testing.T) {
	root, data := t.TempDir(), t.TempDir()
	id := ID(data, "home")
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("profile.id", id)
	if managedAt(root, data, "home") {
		t.Fatal("staging prevented a manual connection")
	}
	write("enabled", "1")
	if !managedAt(root, data, "home") || managedAt(root, data, "other") || managedAt(root, root, "home") {
		t.Fatal("activation did not select exactly the managed profile")
	}
	for _, invalid := range []string{"", id[:32], id + "\n", id + id} {
		write("profile.id", invalid)
		if managedAt(root, data, "home") {
			t.Fatal("invalid marker matched the profile")
		}
	}
}

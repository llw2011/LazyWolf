//go:build windows

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSetupOfficialIPURL(t *testing.T) {
	const origin = "https://downloads.example.org:8443"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(origin)))
	if got := setupOfficialIPURL(origin, digest); got != origin+"/lazywolf/home/ip" {
		t.Fatal("official installer must not need browser download metadata")
	}
	for _, s := range []string{"", origin + "/", origin + "/other", origin + "?x=1", origin + "@example.org", origin + "#test", origin + "\n"} {
		if setupOfficialIPURL(s, digest) != "" {
			t.Error("untrusted endpoint accepted")
		}
	}
	if setupOfficialIPURL(origin, setupOriginSHA256) != "" {
		t.Fatal("test site unexpectedly trusted in production")
	}
}

func TestSetup3322Cooldown(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	if !reserveSetup3322() || reserveSetup3322() {
		t.Fatal("must allow the first click and skip immediate repeats")
	}
	path := filepath.Join(dir, "LazyWolf-3322.cooldown")
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatal("expected an empty marker")
	}
	past := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(path, past, past); err != nil || !reserveSetup3322() {
		t.Fatal("cooldown did not expire")
	}
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if reserveSetup3322() {
		t.Fatal("must ignore an unrelated file")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "keep" {
		t.Fatal("marker collision changed content")
	}
}

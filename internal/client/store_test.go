package client

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/lock"
	"lazywolf/internal/secret"
)

func TestStoreRoundTrip(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	k := newTestKeys(t)
	data := t.TempDir()
	p, err := Import(data, "home", []byte(k.confText("", "")))
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := Dir(data, "home")
	if _, err := Import(data, "home", []byte(k.confText("", ""))); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second import: %v", err)
	}

	got, err := Load(data, "home")
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != p.Address || got.ServerPublicKey != k.srv || got.Endpoints[0] != "192.168.210.188:51888" || !got.PresharedKey {
		t.Fatalf("loaded %+v", got)
	}
	f, _ := ParseForward("17861=10.66.67.2:80")
	if err := got.AddForward(f); err != nil {
		t.Fatal(err)
	}
	if err := got.AddEndpoint("wolf.example:51888", true); err != nil {
		t.Fatal(err)
	}
	if err := Save(data, got); err != nil {
		t.Fatal(err)
	}
	again, err := Load(data, "home")
	if err != nil || len(again.Forwards) != 1 || again.Forwards[0] != f || again.Endpoints[0] != "wolf.example:51888" {
		t.Fatalf("reload %+v %v", again, err)
	}

	s, err := LoadSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.PrivateKey != k.priv || s.PresharedKey != k.psk || !s.HasPSK {
		t.Fatal("secrets differ")
	}
	s.Zero()

	// No key material on disk in readable form.
	for _, name := range []string{ProfileFile, SecretsFile} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(k.privB64)) || bytes.Contains(b, []byte(k.pskB64)) ||
			bytes.Contains(b, k.priv[:]) || bytes.Contains(b, k.psk[:]) {
			t.Fatalf("%s contains key material", name)
		}
	}
	if names, _ := List(data); len(names) != 1 || names[0] != "home" {
		t.Fatalf("List %v", names)
	}

	// Remove refuses while client run holds the lock.
	l, err := lock.Acquire(filepath.Join(dir, LockFile))
	if err != nil {
		t.Fatal(err)
	}
	if running, _ := Running(dir); !running {
		t.Fatal("lock not seen")
	}
	if err := Remove(data, "home"); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("remove while locked: %v", err)
	}
	l.Release()
	if err := Remove(data, "home"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Root(data)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("client root left behind: %v", err)
	}
	if err := Remove(data, "home"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove missing: %v", err)
	}
	if _, err := Load(data, "home"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("load missing: %v", err)
	}
}

func TestImportFailureLeavesNothing(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	k := newTestKeys(t)
	data := t.TempDir()
	if _, err := Import(data, "home", []byte(k.confText("PostUp = x", ""))); err == nil {
		t.Fatal("bad conf imported")
	}
	if _, err := Import(data, "Bad Name", []byte(k.confText("", ""))); err == nil {
		t.Fatal("bad name imported")
	}
	if _, err := os.Stat(Root(data)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("left %v", err)
	}
}

func TestLoadStrict(t *testing.T) {
	p, _ := testProfile(t)
	data := t.TempDir()
	dir, _ := Dir(data, "home")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Save(data, p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, ProfileFile))
	for name, mut := range map[string][]byte{
		"unknown field": bytes.Replace(b, []byte(`"schema"`), []byte(`"private_key": "x", "schema"`), 1),
		"schema":        bytes.Replace(b, []byte(`"schema": 1`), []byte(`"schema": 2`), 1),
		"name":          bytes.Replace(b, []byte(`"name": "home"`), []byte(`"name": "work"`), 1),
		"forward":       bytes.Replace(b, []byte(`"forwards": []`), []byte(`"forwards": [{"proto":"tcp","listen":"0.0.0.0:80","target":"10.66.67.2:80"}]`), 1),
		"trailing":      append(append([]byte{}, b...), []byte("{}")...),
	} {
		if bytes.Equal(mut, b) {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if err := os.WriteFile(filepath.Join(dir, ProfileFile), mut, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(data, "home"); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/secret"
)

func TestClaimClientKeySavesRelay(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	r := newKeyRig(t)
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		t.Fatal(err)
	}
	spki := strings.Repeat("ab", 32)
	r.reply = func(w http.ResponseWriter, pub string) {
		m := r.jsonReply(pub)
		m["endpoints"] = []string{"127.0.0.1:51888", "relay://vpn.example.com:9443"}
		m["relay"] = map[string]string{
			"url":         "vpn.example.com:9443",
			"spki_sha256": spki,
			"secret":      hex.EncodeToString(secretBytes),
		}
		r.used = true
		writeJSON(w, 200, m)
	}
	data := t.TempDir()
	res, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.ClientKey {
		t.Fatalf("result %+v", res)
	}
	p, err := Load(data, "home")
	if err != nil {
		t.Fatal(err)
	}
	if p.RelayURL != "vpn.example.com:9443" || p.RelaySPKISHA256 != spki {
		t.Fatalf("relay fields %+v", p)
	}
	if strings.Join(p.Endpoints, ",") != "127.0.0.1:51888,relay://vpn.example.com:9443" {
		t.Fatalf("endpoints %v", p.Endpoints)
	}
	dir, err := Dir(data, "home")
	if err != nil {
		t.Fatal(err)
	}
	got, err := LoadRelaySecret(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(got)
	if hex.EncodeToString(got) != hex.EncodeToString(secretBytes) {
		t.Fatal("relay.dpapi mismatch")
	}
	// profile.json must not hold the secret
	raw, err := os.ReadFile(filepath.Join(dir, ProfileFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), hex.EncodeToString(secretBytes)) {
		t.Fatal("relay secret leaked into profile.json")
	}
	dial, err := LoadRelayDial(dir, p)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(dial.Secret)
	if dial.Addr != p.RelayURL || len(dial.Secret) != 32 {
		t.Fatalf("dial %+v", dial)
	}
}

func TestDirectEndpointsDropsRelay(t *testing.T) {
	got := directEndpoints([]string{"a.example:1", "relay://b.example:2", "relay-tls://c.example:3", "d.example:4"})
	if strings.Join(got, ",") != "a.example:1,d.example:4" {
		t.Fatalf("%v", got)
	}
}

func TestRelaySecretRoundTrip(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	dir := t.TempDir()
	sec := make([]byte, 32)
	_, _ = rand.Read(sec)
	if err := SaveRelaySecret(dir, sec); err != nil {
		t.Fatal(err)
	}
	got, err := LoadRelaySecret(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(got)
	if hex.EncodeToString(got) != hex.EncodeToString(sec) {
		t.Fatal("mismatch")
	}
	if _, err := LoadRelaySecret(t.TempDir()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

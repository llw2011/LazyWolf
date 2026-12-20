package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestHTTPCompatPersistenceAndLegacyDefault(t *testing.T) {
	s, dir := open(t)
	sv := mustService(t, s, "web", 80)
	before, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, []byte("http_compat")) {
		t.Fatal("default changed old state shape")
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, FileName))
	if !bytes.Equal(before, after) {
		t.Fatal("opening legacy default rewrote state")
	}
	legacyState, _, err := decode(before)
	if err != nil {
		t.Fatal(err)
	}
	legacyState.Version = 4
	legacyState.Services[0].HTTPCompat = true
	if err := migrate(&legacyState); !errors.Is(err, ErrCorrupt) {
		t.Fatal("accepted HTTP field in older schema")
	}
	sv.HTTPCompat = true
	if _, err := reopened.UpdateService(sv); err != nil {
		t.Fatal(err)
	}
	active, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := active.Service(sv.ID)
	if err != nil || !got.HTTPCompat {
		t.Fatal("HTTP mode not persisted")
	}
	// This is the pre-extension Service shape with the same strict decoder
	// used by older builds. They must fail closed, not silently drop mode.
	type legacyService struct {
		ID           string     `json:"id"`
		Name         string     `json:"name"`
		VirtualIP    netip.Addr `json:"virtual_ip"`
		Port         uint16     `json:"port"`
		Proto        Proto      `json:"proto"`
		TargetHost   string     `json:"target_host"`
		TargetPort   uint16     `json:"target_port"`
		LoginProtect *bool      `json:"login_protect,omitempty"`
	}
	decodeLegacy := func(service Service) error {
		blob, _ := json.Marshal(service)
		dec := json.NewDecoder(bytes.NewReader(blob))
		dec.DisallowUnknownFields()
		return dec.Decode(new(legacyService))
	}
	if decodeLegacy(got) == nil {
		t.Fatal("legacy reader silently accepted active HTTP mode")
	}
	got.HTTPCompat = false
	if _, err := active.UpdateService(got); err != nil {
		t.Fatal(err)
	}
	if err := decodeLegacy(got); err != nil {
		t.Fatal("disabled HTTP mode not representable by legacy reader", err)
	}
	rolledBack, _ := os.ReadFile(filepath.Join(dir, FileName))
	if bytes.Contains(rolledBack, []byte("http_compat")) {
		t.Fatal("disabled field not omitted")
	}
}

func TestHTTPCompatValidation(t *testing.T) {
	s, _ := open(t)
	for _, test := range []struct {
		host  string
		proto Proto
	}{{"127.0.0.1", UDP}, {"user@host", TCP}, {"host:80", TCP}, {"host?x", TCP}, {"host#x", TCP}} {
		_, err := s.AddService(Service{Name: "bad", Port: 80, Proto: test.proto, TargetHost: test.host, TargetPort: 80, HTTPCompat: true})
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted incompatible target %s/%s: %v", test.host, test.proto, err)
		}
	}
}

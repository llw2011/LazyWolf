package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/secret"
	"lazywolf/internal/tlspin"
)

func TestClaimCatalogMetadata(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	for _, version := range []int{0, 1, 2} {
		r := newKeyRig(t)
		r.reply = func(w http.ResponseWriter, pub string) {
			reply := r.jsonReply(pub)
			reply["device"] = map[string]string{"id": "dev_0123456789abcdef", "name": "desktop"}
			reply["catalog_version"] = version
			writeJSON(w, http.StatusOK, reply)
		}
		data := t.TempDir()
		result, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{})
		if err != nil {
			t.Fatal(err)
		}
		p, err := Load(data, "home")
		if err != nil {
			t.Fatal(err)
		}
		if p.DeviceID != result.Profile.DeviceID || p.DeviceID != "dev_0123456789abcdef" {
			t.Fatal("claim device identity was not retained")
		}
		if version == devicecatalog.Version {
			if p.ConsoleOrigin != r.srv.URL || p.CatalogVersion != version || p.APIPrefix != "" {
				t.Fatal("claim catalog origin not retained or a prefix was invented")
			}
		} else if p.ConsoleOrigin != "" || p.CatalogVersion != 0 || p.APIPrefix != "" {
			t.Fatal("unsupported catalog capability enabled")
		}
	}
}

func TestFetchServicesPinnedAndRouted(t *testing.T) {
	p, k := testProfile(t)
	s := &Secrets{PrivateKey: k.priv, PresharedKey: k.psk, HasPSK: true}
	defer s.Zero()
	if _, err := FetchServices(context.Background(), p, s); !errors.Is(err, devicecatalog.ErrUnsupported) {
		t.Fatal("imported profile did not remain offline")
	}
	const id = "dev_0123456789abcdef"
	token, err := devicecatalog.DeriveToken(k.psk, k.srv, id)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != devicecatalog.Path || r.Header.Get(devicecatalog.DeviceHeader) != id || r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) {
			t.Error("wrong catalog credential or path")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Purpose: devicecatalog.PurposeHome, Services: []devicecatalog.Service{{ID: "svc_0123456789abcdef", Name: "Web", VirtualIP: "10.66.67.2", Port: 80, Proto: "tcp"}}})
	}))
	defer srv.Close()
	p.DeviceID, p.ConsoleOrigin, p.CatalogVersion = id, srv.URL, devicecatalog.Version
	p.ConsoleSPKISHA256 = tlspin.Of(srv.Certificate()).String()
	r, err := FetchServices(context.Background(), p, s)
	if err != nil || r.Purpose != devicecatalog.PurposeHome || len(r.Services) != 1 || requests.Load() != 1 {
		t.Fatalf("catalog read failed: %v", err)
	}
	if s.PresharedKey.IsZero() || s.PrivateKey.IsZero() {
		t.Fatal("catalog consumed caller-owned keys")
	}
	p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.66.66.1/32")}
	if _, err := FetchServices(context.Background(), p, s); !errors.Is(err, devicecatalog.ErrReply) {
		t.Fatal("unreachable catalog target accepted")
	}
	p.ConsoleOrigin = "https://example.test:7660/path"
	if _, err := FetchServices(context.Background(), p, s); !errors.Is(err, ErrProfile) || requests.Load() != 2 {
		t.Fatal("invalid metadata made a request")
	}
}

func TestProfileCatalogMetadataValidation(t *testing.T) {
	for _, edit := range []func(*Profile){
		func(p *Profile) { p.CatalogVersion = 1 },
		func(p *Profile) { p.CatalogVersion = 2 },
		func(p *Profile) { p.ConsoleOrigin = "https://example.test:7660" },
		func(p *Profile) { p.DeviceID = "https://example.test:7660/claim/abcdefghijklmnopqrstuv" },
		func(p *Profile) { p.APIPrefix = devicecatalog.PublicAPIPrefix },
		func(p *Profile) {
			p.DeviceID, p.ConsoleOrigin, p.CatalogVersion = "dev_0123456789abcdef", "https://example.test:7660", devicecatalog.Version
			p.APIPrefix = "/elsewhere"
		},
	} {
		p, _ := testProfile(t)
		edit(p)
		if p.Validate() == nil {
			t.Fatal("incomplete or unsafe catalog metadata accepted")
		}
	}
}

func TestClaimStoresAdvertisedAPIPrefix(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	r := newKeyRig(t)
	r.reply = func(w http.ResponseWriter, pub string) {
		reply := r.jsonReply(pub)
		reply["device"] = map[string]string{"id": "dev_0123456789abcdef", "name": "desktop"}
		reply["catalog_version"] = devicecatalog.Version
		reply["api_prefix"] = devicecatalog.PublicAPIPrefix + "/api"
		writeJSON(w, http.StatusOK, reply)
	}
	data := t.TempDir()
	if _, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{}); err != nil {
		t.Fatal(err)
	}
	p, err := Load(data, "home")
	if err != nil || p.ConsoleOrigin != r.srv.URL || p.APIPrefix != devicecatalog.PublicAPIPrefix {
		t.Fatalf("advertised prefix not stored: origin=%q prefix=%q err=%v", p.ConsoleOrigin, p.APIPrefix, err)
	}
}

func TestClaimIgnoresUnknownAPIPrefix(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	r := newKeyRig(t)
	r.reply = func(w http.ResponseWriter, pub string) {
		reply := r.jsonReply(pub)
		reply["device"] = map[string]string{"id": "dev_0123456789abcdef", "name": "desktop"}
		reply["catalog_version"] = devicecatalog.Version
		reply["api_prefix"] = "/elsewhere"
		writeJSON(w, http.StatusOK, reply)
	}
	data := t.TempDir()
	if _, err := Claim(context.Background(), data, "home", r.link(), r.pin, ClaimOptions{}); err != nil {
		t.Fatal(err)
	}
	p, err := Load(data, "home")
	if err != nil || p.CatalogVersion != devicecatalog.Version || p.APIPrefix != "" {
		t.Fatalf("unknown prefix failed the claim or was stored: prefix=%q err=%v", p.APIPrefix, err)
	}
}

func TestFetchServicesPrefixFallbackAndStoredPath(t *testing.T) {
	p, k := testProfile(t)
	s := &Secrets{PrivateKey: k.priv, PresharedKey: k.psk, HasPSK: true}
	defer s.Zero()
	const id = "dev_0123456789abcdef"
	var root, prefixed atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case devicecatalog.Path:
			root.Add(1)
			http.Error(w, "404 Not Found", http.StatusNotFound)
		case devicecatalog.PublicAPIPrefix + devicecatalog.Path:
			prefixed.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{{ID: "svc_0123456789abcdef", Name: "Web", VirtualIP: "10.66.67.2", Port: 80, Proto: "tcp"}}})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p.DeviceID, p.ConsoleOrigin, p.CatalogVersion = id, srv.URL, devicecatalog.Version
	p.ConsoleSPKISHA256 = tlspin.Of(srv.Certificate()).String()
	// Existing profile: no stored prefix, root 404, then public prefix.
	r, used, err := FetchServicesPrefix(context.Background(), p, s)
	if err != nil || used != devicecatalog.PublicAPIPrefix || len(r.Services) != 1 || root.Load() != 1 || prefixed.Load() != 1 {
		t.Fatalf("existing profile fallback: err=%v used=%q root=%d prefixed=%d", err, used, root.Load(), prefixed.Load())
	}
	if p.APIPrefix != "" {
		t.Fatal("FetchServicesPrefix wrote the profile")
	}
	root.Store(0)
	prefixed.Store(0)
	p.APIPrefix = devicecatalog.PublicAPIPrefix
	r, used, err = FetchServicesPrefix(context.Background(), p, s)
	if err != nil || used != devicecatalog.PublicAPIPrefix || root.Load() != 0 || prefixed.Load() != 1 {
		t.Fatalf("stored prefix: err=%v used=%q root=%d prefixed=%d", err, used, root.Load(), prefixed.Load())
	}
}

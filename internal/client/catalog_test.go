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
			if p.ConsoleOrigin != r.srv.URL || p.CatalogVersion != version {
				t.Fatal("claim catalog origin not retained")
			}
		} else if p.ConsoleOrigin != "" || p.CatalogVersion != 0 {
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
		_ = json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{{ID: "svc_0123456789abcdef", Name: "Web", VirtualIP: "10.66.67.2", Port: 80, Proto: "tcp"}}})
	}))
	defer srv.Close()
	p.DeviceID, p.ConsoleOrigin, p.CatalogVersion = id, srv.URL, devicecatalog.Version
	p.ConsoleSPKISHA256 = tlspin.Of(srv.Certificate()).String()
	r, err := FetchServices(context.Background(), p, s)
	if err != nil || len(r.Services) != 1 || requests.Load() != 1 {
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
	} {
		p, _ := testProfile(t)
		edit(p)
		if p.Validate() == nil {
			t.Fatal("incomplete or unsafe catalog metadata accepted")
		}
	}
}

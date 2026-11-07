package lwmobile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

func TestCatalogClaimCapabilityAndOrigin(t *testing.T) {
	for _, version := range []int{0, 1, 2} {
		c := newConsole(t)
		c.catalogVersion = version
		c.deviceID = "dev_0123456789abcdef"
		psk := make([]byte, 32)
		out, err := claim(context.Background(), c.link(), c.pin.String(), "home", newKey(t), psk)
		if err != nil {
			t.Fatal(err)
		}
		p, err := parseProfile(out)
		if err != nil {
			t.Fatal(err)
		}
		if version == 1 {
			if p.ConsoleOrigin != c.srv.URL || p.CatalogVersion != 1 {
				t.Fatal("catalog origin not pinned claim origin")
			}
		} else if p.ConsoleOrigin != "" || p.CatalogVersion != 0 {
			t.Fatal("unsupported capability enabled")
		}
		clear(psk)
	}
}

func TestCatalogOldProfileAndMalformedMetadataWipePSK(t *testing.T) {
	psk := newKey(t)
	_, err := FetchServices(profileJSON(t, nil), psk)
	if codeOf(err) != CodeCatalogUnsupported || !isZero(psk) {
		t.Fatal("old profile must remain offline and wipe key")
	}
	for _, mod := range []func(map[string]any){
		func(m map[string]any) { m["catalog_version"] = 1 },
		func(m map[string]any) { m["console_origin"] = "https://example.test:7660" },
		func(m map[string]any) { m["catalog_version"] = 2 },
		func(m map[string]any) { m["private_key"] = "never-echo-secret" },
	} {
		psk := newKey(t)
		_, err := FetchServices(profileJSON(t, mod), psk)
		if codeOf(err) != CodeProfile || !isZero(psk) || strings.Contains(err.Error(), "never-echo-secret") {
			t.Fatal("invalid metadata accepted or echoed")
		}
	}
}

func TestCatalogBridgePinnedRequestRouteAndKeyCleanup(t *testing.T) {
	const id = "dev_0123456789abcdef"
	var key keys.PresharedKey
	for i := range key {
		key[i] = byte(i + 1)
	}
	token, _ := devicecatalog.DeriveToken(key, serverPub, id)
	var requests atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != devicecatalog.Path || r.Header.Get(devicecatalog.DeviceHeader) != id || r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) {
			t.Error("bridge sent wrong credential")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{{ID: "svc_0123456789abcdef", Name: "SSH", VirtualIP: "10.66.67.2", Port: 22, Proto: "tcp"}}})
	}))
	defer s.Close()
	profile := func(allowed []string) string {
		return profileJSON(t, func(m map[string]any) {
			m["catalog_version"] = 1
			m["console_origin"] = s.URL
			m["console_spki_sha256"] = tlspin.Of(s.Certificate()).String()
			m["device_id"] = id
			m["preshared_key"] = true
			if allowed != nil {
				m["allowed_ips"] = allowed
			}
		})
	}
	psk := append([]byte(nil), key[:]...)
	out, err := FetchServices(profile(nil), psk)
	if err != nil || !strings.Contains(out, "10.66.67.2") || !isZero(psk) || requests.Load() != 1 {
		t.Fatalf("bridge fetch failed: %v", err)
	}
	psk = append([]byte(nil), key[:]...)
	_, err = FetchServices(profile([]string{"10.66.66.1/32"}), psk)
	if codeOf(err) != CodeCatalogReply || !isZero(psk) {
		t.Fatal("unrouted service accepted")
	}
	psk = []byte{1}
	_, err = FetchServices(profile(nil), psk)
	if codeOf(err) != CodePSK || !isZero(psk) || requests.Load() != 2 {
		t.Fatal("bad PSK sent a request")
	}
}

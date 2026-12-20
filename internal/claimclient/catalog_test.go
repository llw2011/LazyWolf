package claimclient

import (
	"encoding/json"
	"strconv"
	"testing"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
)

func TestCatalogCapabilityIsOptionalAndFutureSafe(t *testing.T) {
	private, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Zero()
	pub, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer serverPrivate.Zero()
	server, err := serverPrivate.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	for _, version := range []int{0, 1, 2, 999} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			wire := map[string]any{
				"format": ReplyFormat, "device": map[string]string{"id": "dev_0123456789abcdef", "name": "phone"},
				"public_key": pub.String(), "address": "10.66.66.2/32", "dns": []string{"10.66.66.1"}, "mtu": 1412,
				"server_public_key": server.String(), "preshared_key": string(psk.AppendBase64(nil)),
				"allowed_ips": []string{"10.66.66.1/32", "10.66.67.0/24"}, "endpoints": []string{"test.example:51888"},
				"persistent_keepalive": 25,
			}
			if version != 0 {
				wire["catalog_version"] = version
			}
			b, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(b)
			r, err := ParseReply(b, pub)
			defer r.Zero()
			if err != nil || r.CatalogVersion != version || r.Address.String() != "10.66.66.2/32" || r.PresharedKey != psk {
				t.Fatalf("capability version %d changed the normal claim result: %v", version, err)
			}
		})
	}
}

func TestParseReplyAPIPrefix(t *testing.T) {
	private, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Zero()
	pub, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer serverPrivate.Zero()
	server, err := serverPrivate.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	base := map[string]any{
		"format": ReplyFormat, "device": map[string]string{"id": "dev_0123456789abcdef", "name": "phone"},
		"public_key": pub.String(), "address": "10.66.66.2/32", "dns": []string{"10.66.66.1"}, "mtu": 1412,
		"server_public_key": server.String(), "preshared_key": string(psk.AppendBase64(nil)),
		"allowed_ips": []string{"10.66.66.1/32", "10.66.67.0/24"}, "endpoints": []string{"test.example:51888"},
		"persistent_keepalive": 25, "catalog_version": 1,
	}
	cases := []struct {
		raw  any
		want string
	}{
		{nil, ""},
		{"", ""},
		{devicecatalog.PublicAPIPrefix, devicecatalog.PublicAPIPrefix},
		{devicecatalog.PublicAPIPrefix + "/api", devicecatalog.PublicAPIPrefix},
		{"/elsewhere", ""},
		{"https://example.test:8443/lazywolf", ""},
	}
	for _, tc := range cases {
		wire := map[string]any{}
		for k, v := range base {
			wire[k] = v
		}
		if tc.raw != nil {
			wire["api_prefix"] = tc.raw
		}
		b, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		r, err := ParseReply(b, pub)
		if err != nil || r.APIPrefix != tc.want || r.CatalogVersion != 1 {
			t.Fatalf("api_prefix %v: got %q err=%v", tc.raw, r.APIPrefix, err)
		}
		r.Zero()
		clear(b)
	}
}

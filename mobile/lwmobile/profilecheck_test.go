package lwmobile

import (
	"strings"
	"testing"
)

func TestProfileSharedValidationWiring(t *testing.T) {
	for key, value := range map[string]any{
		"schema": 2, "name": "Home", "address": "10.66.66.3/24",
		"dns": []string{"::1"}, "mtu": 1279,
		"server_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"allowed_ips":       []string{"10.66.67.1/24"}, "persistent_keepalive": 65536,
		"endpoints": []string{"Server.example:51820", "server.example:51820"},
		"resolver":  "dns.example:53", "console_spki_sha256": strings.Repeat("AB", 32),
	} {
		t.Run(key, func(t *testing.T) {
			err := ValidateProfile(profileJSON(t, func(m map[string]any) { m[key] = value }))
			if codeOf(err) != CodeProfile {
				t.Fatalf("bad %s accepted or lost mobile error code: %v", key, err)
			}
		})
	}
	// These deliberate platform differences must survive extraction.
	for _, name := range []string{"con", "aux", "nul", "com1", "lpt9"} {
		if err := ValidateProfile(profileJSON(t, func(m map[string]any) { m["name"] = name })); err != nil {
			t.Fatalf("Android profile rejected Windows-only reserved name %q: %v", name, err)
		}
	}
	if err := ValidateProfile(profileJSON(t, func(m map[string]any) { m["endpoints"] = []string{} })); codeOf(err) != CodeProfile {
		t.Fatalf("Android accepted a profile without an endpoint: %v", err)
	}
	if err := ValidateProfile(profileJSON(t, func(m map[string]any) { m["resolver"] = "192.0.2.53:53" })); err != nil {
		t.Fatalf("explicit IPv4 resolver rejected: %v", err)
	}
	// Metadata not in the common connection view remains mandatory here.
	for key, value := range map[string]any{
		"device_id": strings.Repeat("d", 65), "device_name": strings.Repeat("n", 257),
		"catalog_version": 1, "console_origin": "https://example.test:7660",
	} {
		if err := ValidateProfile(profileJSON(t, func(m map[string]any) { m[key] = value })); codeOf(err) != CodeProfile {
			t.Fatalf("invalid or incomplete %s accepted: %v", key, err)
		}
	}
}

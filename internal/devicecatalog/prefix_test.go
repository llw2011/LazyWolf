package devicecatalog

import "testing"

func TestCanonicalAPIPrefixAndCatalogPath(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw     string
		want    string
		wantErr bool
		path    string
	}{
		{"", "", false, Path},
		{"/", "", false, Path},
		{"  ", "", false, Path},
		{PublicAPIPrefix, PublicAPIPrefix, false, PublicAPIPrefix + Path},
		{PublicAPIPrefix + "/", PublicAPIPrefix, false, PublicAPIPrefix + Path},
		{PublicAPIPrefix + "/api", PublicAPIPrefix, false, PublicAPIPrefix + Path},
		{PublicAPIPrefix + "/api/", PublicAPIPrefix, false, PublicAPIPrefix + Path},
		{"/other", "", true, Path},
		{"//lazywolf", "", true, Path},
		{"lazywolf", "", true, Path},
		{"/lazywolf/api/device/services", "", true, Path},
		{"https://example.test:8443", "", true, Path},
		{"https://example.test:8443/lazywolf", "", true, Path},
	}
	for _, tc := range cases {
		got, err := CanonicalAPIPrefix(tc.raw)
		if tc.wantErr {
			if err == nil || got != "" {
				t.Fatalf("CanonicalAPIPrefix(%q) = %q, %v; want error", tc.raw, got, err)
			}
		} else if err != nil || got != tc.want {
			t.Fatalf("CanonicalAPIPrefix(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
		if p := CatalogPath(tc.raw); p != tc.path {
			t.Fatalf("CatalogPath(%q) = %q; want %q", tc.raw, p, tc.path)
		}
	}
}

func TestAdvertisedAPIPrefixIsPortOnly(t *testing.T) {
	t.Parallel()
	if got := AdvertisedAPIPrefix(8443, 7660); got != PublicAPIPrefix {
		t.Fatalf("published front door: got %q", got)
	}
	if got := AdvertisedAPIPrefix(7660, 7660); got != "" {
		t.Fatalf("direct listen port advertised %q", got)
	}
	if got := AdvertisedAPIPrefix(443, 7660); got != PublicAPIPrefix {
		t.Fatalf("https default published port: got %q", got)
	}
	if got := AdvertisedAPIPrefix(0, 7660); got != "" {
		t.Fatalf("missing client port advertised %q", got)
	}
	if got := AdvertisedAPIPrefix(8443, 0); got != "" {
		t.Fatalf("unknown listen port advertised %q", got)
	}
}

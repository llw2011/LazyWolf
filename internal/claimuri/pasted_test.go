package claimuri

import (
	"strings"
	"testing"
)

func TestLooksLikeClaim(t *testing.T) {
	tok := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde"
	link := "https://192.168.210.188:7660/claim/" + tok
	code, err := Build(link, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{link, code, strings.ToUpper(code), " " + code, "LazyWolf:x", "192.168.210.188:7660/CLAIM/" + tok, "u=https%3A%2F%2Fh%3A1%2Fclaim%2F" + tok, "ftp://x"} {
		if !LooksLikeClaim(s) {
			t.Errorf("LooksLikeClaim(%.30q) = false", s)
		}
	}
	for _, s := range []string{"", "home", "bogus", "endpoint add", "127.0.0.1:7660", "192.168.211.0/24", "LocalSubnet", `C:\Users\me\x.conf`, "udp:5353=10.66.67.2:53", "claim", strings.Repeat("ab:", 31) + "ab", "relay://vpn.example.com:9443", "relay-tls://192.0.2.10:9443"} {
		if LooksLikeClaim(s) {
			t.Errorf("LooksLikeClaim(%q) = true", s)
		}
	}
	// -url: https:// is expected, a claim path or code is not.
	for s, want := range map[string]bool{"https://127.0.0.1:7660": false, "ftp://x": false, link: true, code: true, "https://h:1/Claim/x": true} {
		if LooksLikeClaimLink(s) != want {
			t.Errorf("LooksLikeClaimLink(%.30q) != %v", s, want)
		}
	}
	if m := NotA("a pin"); m != "this looks like a claim link or claim code, not a pin (not repeated here: it may hold a one-time token)" {
		t.Errorf("NotA: %q", m)
	}
}

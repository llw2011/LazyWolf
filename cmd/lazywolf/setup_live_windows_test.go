//go:build windows

package main

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// Opt-in only. Regular builds never ask a remote site for the user's IP.
func TestLiveSetupPublicIP(t *testing.T) {
	origin := os.Getenv("LAZYWOLF_TEST_SETUP_IP_ORIGIN")
	if origin == "" {
		t.Skip("set the trusted origin to exercise HTTPS public IP discovery")
	}
	if setupOfficialIPURL(origin, setupOriginSHA256) == "" {
		t.Fatal("untrusted IP service")
	}
	t.Setenv("LAZYWOLF_SETUP_IP_ORIGIN", origin)
	var out bytes.Buffer
	if cmdServiceIO([]string{"setup-public-ip"}, &out, &out) != 0 {
		t.Fatal("setup public IP check failed")
	}
	report, terminated := strings.CutSuffix(out.String(), "\n")
	lines := strings.Split(report, "\n")
	if !terminated || len(lines) != 6 || lines[0] != "LWIP4" || lines[4] != "lookup" {
		t.Fatal("invalid setup IP response")
	}
	if lines[5] != "-" {
		local, err := netip.ParseAddr(lines[5])
		if err != nil || setupIPClass(local) == "none" || (lines[1] != "official" && lines[1] != "pair") {
			t.Fatal("invalid local address or unverified route")
		}
	}
	switch lines[1] {
	case "official", "pair":
	case "oray", "3322", "ip111":
		if lines[3] != "unknown" {
			t.Fatal("unconfirmed fallback eligible for autofill")
		}
	case "conflict":
		if lines[2] != "-" || lines[3] != "unknown" {
			t.Fatal("selected a disputed address")
		}
		t.Log("multiple exits, no address selected")
		return
	default:
		t.Fatal("no available public IPv4 service")
	}
	ip, err := netip.ParseAddr(lines[2])
	if err != nil || setupIPClass(ip) != "public" {
		t.Fatal("invalid address")
	}
	if lines[3] != "match" && lines[3] != "different" && lines[3] != "unknown" {
		t.Fatal("invalid comparison")
	}
	t.Logf("public IPv4 confirmed, source=%s comparison=%s (address withheld)", lines[1], lines[3])
}

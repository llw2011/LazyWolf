//go:build windows

package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSetupReachRequiresSignedOriginAndNoExtraArguments(t *testing.T) {
	for _, origin := range []string{"", "https://untrusted.example:8443"} {
		t.Setenv("LAZYWOLF_SETUP_IP_ORIGIN", origin)
		var out bytes.Buffer
		if cmdServiceIO([]string{"setup-reach"}, &out, &out) != 0 ||
			out.String() != "LWIP4\nunknown\n-\nunknown\nunknown\n-\n" {
			t.Fatal("unexpected probe result without trusted site")
		}
		out.Reset()
		if cmdServiceIO([]string{"setup-reach", "example.org:8443"}, &out, &out) != 2 || out.Len() != 0 {
			t.Fatal("setup must not accept user supplied callback targets")
		}
	}
}

func TestSetupReachTrustBoundary(t *testing.T) {
	ip := netip.MustParseAddr("8.8.4.4")
	calls := 0
	check := func(ctx context.Context, rt http.RoundTripper, endpoint string, expected netip.Addr) string {
		calls++
		tr := rt.(*http.Transport)
		deadline, has := ctx.Deadline()
		if tr.Proxy != nil || !tr.DisableCompression || tr.DialContext == nil || !has || time.Until(deadline) > 95*time.Second || time.Until(deadline) < 90*time.Second ||
			expected != ip || endpoint != "https://downloads.example.org:8443/lazywolf/home/reach" {
			t.Fatal("unsafe reach transport")
		}
		return "ok"
	}
	for _, source := range []string{"pair", "oray", "ip111", "3322", "unknown", "conflict"} {
		if (setupIPResult{source: source, ip: ip}).reachStatus(setupProbeOfficialURL, false, check) != "unknown" {
			t.Fatal("third party could request a callback")
		}
	}
	for _, bad := range []string{"127.0.0.1", "192.168.1.2", "100.64.0.1", "::1", "::ffff:8.8.4.4"} {
		if (setupIPResult{source: "official", ip: netip.MustParseAddr(bad)}).reachStatus(setupProbeOfficialURL, false, check) != "unknown" {
			t.Fatal("non-public address accepted")
		}
	}
	r := setupIPResult{source: "official", ip: ip}
	same := r
	same.peer = ip
	if same.reachStatus(setupProbeOfficialURL, false, check) != "same" || calls != 0 {
		t.Fatal("a loopback across a router cannot confirm an external route")
	}
	if r.reachStatus("", false, check) != "unknown" || r.reachStatus(setupProbeOfficialURL, true, check) != "proxy" || calls != 0 {
		t.Fatal("callback must never target a proxy or use an empty site")
	}
	var out bytes.Buffer
	if r.writeReport(&out, "different", r.reachStatus(setupProbeOfficialURL, false, check), false) != 0 ||
		out.String() != "LWIP4\nofficial\n8.8.4.4\ndifferent\nok\n-\n" || calls != 1 {
		t.Fatal("confirmed port forwarding was lost")
	}
}

func TestSetupReachUsesPostAfterNetworkChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	get := setupRoundTrip(func(req *http.Request) (*http.Response, error) {
		return setupProbeReply(t, req, "other interface")
	})
	r := lookupSetupIP(ctx, get, setupProbeOfficialURL, func() bool { return false })
	if r.local != netip.MustParseAddr("10.1.2.3") {
		t.Fatal("initial GET route missing")
	}
	adapters := []setupAddress{{r.local, 1, true}, {netip.MustParseAddr("192.168.1.2"), 2, true}}
	comparison := r.compare(adapters, false)
	status := r.reachStatus(setupProbeOfficialURL, false, func(ctx context.Context, _ http.RoundTripper, _ string, _ netip.Addr) string {
		return r.verifyRoute(ctx, func(ctx context.Context) string {
			httptrace.ContextClientTrace(ctx).GotConn(httptrace.GotConnInfo{
				Conn: setupTestConn{local: net.IPv4(192, 168, 1, 2)},
			})
			return "ok"
		}, func(context.Context) string { return "allow" })
	})
	var out bytes.Buffer
	if r.writeReport(&out, comparison, status, false) != 0 ||
		out.String() != "LWIP4\nofficial\n8.8.8.8\nunknown\nok\n192.168.1.2\n" {
		t.Fatalf("incorrect result after network change %q", out.String())
	}
}

func TestSetupRouteAfterWindowsDecision(t *testing.T) {
	for _, tc := range []struct{ network, rule, route, result, display string }{
		{"blocked", "block", "10.0.1.6", "firewall", "10.0.1.6"},
		{"blocked", "allow", "10.0.1.6", "blocked", "10.0.1.6"},
		{"blocked", "unknown", "172.16.3.2", "blocked", "172.16.3.2"},
		{"blocked", "off", "127.0.0.1", "blocked", "-"},
		{"blocked", "allow", "169.254.0.1", "blocked", "-"},
		{"blocked", "allow", "192.0.2.1", "blocked", "-"},
		{"blocked", "allow", "2001:4860:4860::8888", "blocked", "-"},
		{"blocked", "allow", "100.64.1.2", "blocked", "100.64.1.2"},
		{"blocked", "allow", "8.8.4.4", "blocked", "8.8.4.4"},
		{"blocked", "allow", "", "blocked", "-"},
		{"firewall", "block", "", "firewall", "-"},
		{"control", "block", "192.168.5.2", "control", "192.168.5.2"},
		{"device", "block", "10.0.2.1", "device", "10.0.2.1"},
		{"misrouted", "block", "10.0.2.1", "misrouted", "10.0.2.1"},
		{"ok", "block", "10.0.2.1", "ok", "10.0.2.1"},
		{"cancelled", "block", "10.0.2.1", "cancelled", "-"},
		{"expired", "block", "10.0.2.1", "expired", "-"},
		{"cooldown", "block", "10.0.2.1", "cooldown", "-"},
		{"changed", "block", "10.0.2.1", "changed", "-"},
		{"proxy", "block", "10.0.2.1", "proxy", "-"},
		{"unknown", "block", "10.0.2.1", "unknown", "-"},
	} {
		r := setupIPResult{source: "official", ip: netip.MustParseAddr("8.8.8.8"),
			local: netip.MustParseAddr("10.0.0.1"), route: netip.MustParseAddr("10.0.0.2")}
		probed, read := false, false
		got := r.verifyRoute(t.Context(), func(ctx context.Context) string {
			if tc.route != "" {
				httptrace.ContextClientTrace(ctx).GotConn(httptrace.GotConnInfo{
					Conn: setupTestConn{local: net.ParseIP(tc.route)},
				})
			}
			probed = true
			return tc.network
		}, func(context.Context) string {
			if !probed {
				t.Fatal("deny rule was used before callback")
			}
			read = true
			return tc.rule
		})
		var out bytes.Buffer
		if got != tc.result || read != (tc.network == "blocked") || r.writeReport(&out, "unknown", got, false) != 0 ||
			out.String() != "LWIP4\nofficial\n8.8.8.8\nunknown\n"+tc.result+"\n"+tc.display+"\n" {
			t.Errorf("%+v: incorrect decision or route %q", tc, out.String())
		}
		if r.displayRoute(got, true) != "-" {
			t.Fatal("local route disclosed for proxy")
		}
		out.Reset()
		r.source = "pair"
		if r.writeReport(&out, "unknown", got, false) != 0 || !strings.HasSuffix(out.String(), "\n-\n") {
			t.Fatal("local route disclosed for fallback lookup")
		}
	}
}

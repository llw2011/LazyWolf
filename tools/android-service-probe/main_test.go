package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func decodeResult(t *testing.T, output *bytes.Buffer) result {
	t.Helper()
	var r result
	decoder := json.NewDecoder(output)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&r); err != nil {
		t.Fatal("missing structured probe result")
	}
	if decoder.Decode(new(any)) != io.EOF {
		t.Fatal("probe output contains extra text")
	}
	return r
}

func TestFailureJSONPreservesStatusWithoutResponseSecrets(t *testing.T) {
	const secret = "response-secret-must-not-appear"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Private", secret)
		w.Header().Set("Set-Cookie", secret)
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, secret)
	}))
	defer s.Close()
	var output bytes.Buffer
	if execute([]string{"-allow", allowed.String(), "-deny", denied.String()}, &output, fixtureDial(s, false)) == 0 {
		t.Fatal("failed HTTP probe exited successfully")
	}
	if strings.Contains(output.String(), secret) || strings.Contains(output.String(), "X-Private") || strings.Contains(output.String(), "Set-Cookie") {
		t.Fatal("probe leaked response information")
	}
	r := decodeResult(t, &output)
	if r.OK || r.Stage != "default_http" || r.FailureCode != "probe_http_status" || r.AllowedHTTPStatus != 503 || r.AllowedMethod != "GET" || r.DeniedBlocked {
		t.Fatalf("failed HTTP result lost safe diagnostics: %#v", r)
	}
}

func TestEveryFailurePathEmitsJSONAndRedactsInputs(t *testing.T) {
	const secret = "argument-or-network-secret-must-not-appear"
	for _, args := range [][]string{{"-unknown=" + secret}, {"-allow", secret, "-deny", denied.String()}, {"-allow", allowed.String(), "-deny", denied.String()}} {
		var output bytes.Buffer
		failureDial := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New(secret) }
		if execute(args, &output, failureDial) == 0 || strings.Contains(output.String(), secret) {
			t.Fatal("failure succeeded or echoed secret input")
		}
		r := decodeResult(t, &output)
		if r.OK || r.FailureCode == "" || r.Stage == "" {
			t.Fatal("failure lacks structured diagnostic")
		}
	}
	var output bytes.Buffer
	writeResult(&output, result{Stage: "validation"}, errors.New(secret))
	if strings.Contains(output.String(), secret) || decodeResult(t, &output).FailureCode != "probe_failed" {
		t.Fatal("unknown error was not redacted")
	}
}

func TestOriginalHostOverrideKeepsVIPDialAndReportsDirectHostFailure(t *testing.T) {
	const originalHost = "127.0.0.1:7861"
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Range") != "bytes=0-0" {
			t.Error("unexpected probe request")
		}
		switch r.Host {
		case allowed.String():
			w.WriteHeader(http.StatusForbidden)
		case originalHost:
			w.WriteHeader(http.StatusOK)
		default:
			t.Error("unexpected Host")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer s.Close()
	dial := fixtureDial(s, false)
	strictDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != allowed.String() && address != denied.String() {
			t.Error("HTTP Host changed the dial destination")
			return nil, errors.New("unexpected destination")
		}
		return dial(ctx, network, address)
	}
	var output bytes.Buffer
	if execute([]string{"-allow", allowed.String(), "-deny", denied.String(), "-http-host", originalHost}, &output, strictDial) != 0 {
		t.Fatal("original Host verification failed")
	}
	r := decodeResult(t, &output)
	if !r.OK || r.Stage != "complete" || r.FailureCode != "" || !r.HTTPHostOverride ||
		r.DefaultHostStatus != 403 || r.DefaultHostMethod != "GET" || r.AllowedHTTPStatus != 200 ||
		r.AllowedMethod != "GET" || !r.DeniedBlocked || r.AllowedRecheckStatus != 200 || requests.Load() != 6 {
		t.Fatalf("Host compatibility evidence was conflated: %#v", r)
	}
}

func TestOriginalHostOverrideRejectsOtherTargetsAndNetworkFailures(t *testing.T) {
	for _, host := range []string{"localhost:7861", "127.0.0.2:7861", "127.0.0.1:0", "127.0.0.1:07861", "127.0.0.1:65536", "http://127.0.0.1:7861", "127.0.0.1:7861\r\nX-Test: test"} {
		var output bytes.Buffer
		dial := func(context.Context, string, string) (net.Conn, error) {
			t.Error("invalid Host reached the network")
			return nil, errors.New("unexpected")
		}
		if execute([]string{"-allow", allowed.String(), "-deny", denied.String(), "-http-host", host}, &output, dial) == 0 ||
			decodeResult(t, &output).FailureCode != "probe_invalid_http_host" {
			t.Fatal("invalid original Host accepted")
		}
	}
	var calls atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("network unavailable")
	}
	var output bytes.Buffer
	if execute([]string{"-allow", allowed.String(), "-deny", denied.String(), "-http-host", "127.0.0.1:7861"}, &output, dial) == 0 {
		t.Fatal("Host override hid a network failure")
	}
	r := decodeResult(t, &output)
	if r.Stage != "default_http" || r.FailureCode != "probe_http_unavailable" || calls.Load() != 1 {
		t.Fatal("network failure did not stop before Host override")
	}
}

func TestDefaultHostForbiddenRemainsFailureWithoutOverride(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer s.Close()
	var output bytes.Buffer
	if execute([]string{"-allow", allowed.String(), "-deny", denied.String()}, &output, fixtureDial(s, false)) == 0 {
		t.Fatal("direct VIP Host 403 was accepted")
	}
	r := decodeResult(t, &output)
	if r.OK || r.HTTPHostOverride || r.DefaultHostStatus != 403 || r.AllowedHTTPStatus != 403 || r.FailureCode != "probe_http_status" || r.DeniedBlocked {
		t.Fatal("direct VIP Host failure was hidden")
	}
}

var allowed = netip.MustParseAddrPort("10.66.67.2:80")
var denied = netip.MustParseAddrPort("10.66.67.3:80")

func fixtureDial(s *httptest.Server, denyOpen bool) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == denied.String() && !denyOpen {
			return nil, errors.New("blocked")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", s.Listener.Addr().String())
	}
}

func TestProbeReadsHeadersAndRechecksAllowedService(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodHead || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected request")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer s.Close()
	r, err := runProbes(context.Background(), allowed, denied, "", fixtureDial(s, false))
	if err != nil || !r.OK || !r.DeniedBlocked || r.AllowedHTTPStatus != 200 || r.AllowedRecheckStatus != 200 || requests.Load() != 2 {
		t.Fatalf("probe did not prove both paths: %v", err)
	}
}

func TestProbeAllowsGetHeadersOnlyWhenHeadUnsupported(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method == http.MethodHead {
			w.WriteHeader(405)
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Range") != "bytes=0-0" {
			t.Error("GET was not bounded")
		}
		w.WriteHeader(206)
	}))
	defer s.Close()
	r, err := runProbes(context.Background(), allowed, denied, "", fixtureDial(s, false))
	if err != nil || !r.OK || r.AllowedMethod != "GET" || requests.Load() != 4 {
		t.Fatalf("HEAD fallback failed: %v", err)
	}
}

func TestProbeRejectsReachableDeniedServiceAndBrokenRecheck(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer s.Close()
	if r, err := runProbes(context.Background(), allowed, denied, "", fixtureDial(s, true)); err == nil || r.OK {
		t.Fatal("reachable denied service accepted")
	}
	var connects atomic.Int32
	dial := fixtureDial(s, false)
	broken := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == allowed.String() && connects.Add(1) > 1 {
			return nil, errors.New("tunnel broke")
		}
		return dial(ctx, network, address)
	}
	if r, err := runProbes(context.Background(), allowed, denied, "", broken); err == nil || r.OK {
		t.Fatal("broken tunnel accepted as ACL evidence")
	}
}

func TestProbeRejectsRedirectOversizedHeaderAndExternalTargets(t *testing.T) {
	for _, test := range []string{"redirect", "header"} {
		t.Run(test, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test == "redirect" {
					w.Header().Set("Location", "http://127.0.0.1:1/")
					w.WriteHeader(302)
				} else {
					w.Header().Set("X-Large", strings.Repeat("x", 9<<10))
					w.WriteHeader(200)
				}
			}))
			defer s.Close()
			if r, err := runProbes(context.Background(), allowed, denied, "", fixtureDial(s, false)); err == nil || r.OK {
				t.Fatal("unsafe HTTP response accepted")
			}
		})
	}
	for _, target := range []string{"127.0.0.1:80", "192.168.1.1:80", "example.com:80", "10.66.67.0:80", "10.66.67.255:80", "10.66.67.2:0", "[::1]:80"} {
		if _, err := virtualAddress(target); err == nil {
			t.Errorf("target accepted: %s", target)
		}
	}
}

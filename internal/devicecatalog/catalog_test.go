package devicecatalog

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

const testDevice = "dev_0123456789abcdef"

func testKeys() (psk keys.PresharedKey, server keys.PublicKey) {
	for i := range psk {
		psk[i], server[i] = byte(i), byte(i+32)
	}
	return
}

func exampleReply() Reply {
	return Reply{Format: Format, Services: []Service{{ID: "svc_0123456789abcdef", Name: "远程桌面", VirtualIP: "10.66.67.2", Port: 3389, Proto: "tcp"}}}
}

func TestDerivationVectorAndSeparation(t *testing.T) {
	psk, server := testKeys()
	token, err := DeriveToken(psk, server, testDevice)
	// Independently calculated with the RFC 5869 Extract/Expand HMAC steps.
	if err != nil || hex.EncodeToString(token[:]) != "de1b4af469325a38f162b471e025ad12c595bfd86cd409998e43e01b5f395f76" {
		t.Fatal("KDF vector mismatch")
	}
	other, _ := DeriveToken(psk, server, "dev_fedcba9876543210")
	if token == other {
		t.Fatal("device binding missing")
	}
	server[0]++
	other, _ = DeriveToken(psk, server, testDevice)
	if token == other {
		t.Fatal("server binding missing")
	}
	if _, err := DeriveToken(keys.PresharedKey{}, server, testDevice); err == nil {
		t.Fatal("zero key accepted")
	}
	if _, err := DeriveToken(psk, server, testDevice+"\x00"); err == nil {
		t.Fatal("noncanonical identity accepted")
	}
}

func TestOriginAndResponseValidation(t *testing.T) {
	for _, origin := range []string{"http://127.0.0.1:443", "https://u@host:443", "https://host:443/", "https://host:443?", "https://host:443#x", "https://host:443/path", "https://host:0443", "https://host", "https://[::1]:443", "https://host:443/claim/secret"} {
		if ValidateOrigin(origin) == nil {
			t.Errorf("origin accepted: %q", origin)
		}
	}
	if ValidateOrigin("https://example.test:7660") != nil {
		t.Fatal("valid origin rejected")
	}
	for _, change := range []func(*Reply){
		func(r *Reply) { r.Services = nil }, func(r *Reply) { r.Format = "other" },
		func(r *Reply) { r.Services[0].VirtualIP = "192.168.1.1" }, func(r *Reply) { r.Services[0].Port = 0 },
		func(r *Reply) { r.Services[0].Proto = "http" }, func(r *Reply) { r.Services[0].Name = "secret\nvalue" },
		func(r *Reply) { r.Services[0].Description = " leading space" },
		func(r *Reply) { r.Services[0].Description = "line\nbreak" },
		func(r *Reply) { r.Services[0].Description = strings.Repeat("长", 121) },
		func(r *Reply) { r.Services = append(r.Services, r.Services[0]) },
	} {
		r := exampleReply()
		change(&r)
		if r.Validate() == nil {
			t.Fatal("invalid response accepted")
		}
	}
	withDescription := exampleReply()
	withDescription.Services[0].Description = "家里的远程电脑"
	if withDescription.Validate() != nil {
		t.Fatal("valid service description rejected")
	}
	if (Reply{Format: Format, Services: []Service{}}).Validate() != nil {
		t.Fatal("empty catalog rejected")
	}
}

func TestPinnedFetchAndNoCredentialOnWrongPin(t *testing.T) {
	psk, server := testKeys()
	token, _ := DeriveToken(psk, server, testDevice)
	var calls atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.RequestURI() != Path || r.Header.Get(DeviceHeader) != testDevice || r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) || r.Header.Get("Cookie") != "" {
			t.Error("incorrect request")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(exampleReply())
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	// A configured proxy must not see the bearer; this port is deliberately closed.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	r, err := Fetch(context.Background(), s.URL, tlspin.Of(s.Certificate()), testDevice, server, psk)
	if err != nil || len(r.Services) != 1 || calls.Load() != 1 {
		t.Fatalf("fetch: %v", err)
	}
	wrong := tlspin.Of(s.Certificate())
	wrong[0] ^= 1
	_, err = Fetch(context.Background(), s.URL, wrong, testDevice, server, psk)
	if !errors.Is(err, tlspin.ErrMismatch) || calls.Load() != 1 {
		t.Fatal("wrong pin sent request or wrong error")
	}
}

func TestResponseErrorsAndRedirectDoNotLeak(t *testing.T) {
	psk, server := testKeys()
	var redirected atomic.Int32
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
	defer destination.Close()
	for _, tc := range []struct {
		name     string
		status   int
		body, ct string
		want     error
	}{
		{"auth", 401, "echo-sensitive-value", "application/json", ErrAuth},
		{"throttled", 429, "echo-sensitive-value", "application/json", ErrThrottled},
		{"old", 404, "old console", "application/json", ErrUnsupported},
		{"redirect", 302, "", "text/html", ErrUnavailable},
		{"wrong type", 200, "{}", "text/html", ErrReply},
		{"trailing", 200, `{"format":"lazywolf-services/1","services":[]} {}`, "application/json", ErrReply},
		{"private field", 200, `{"format":"lazywolf-services/1","services":[],"target_host":"echo-sensitive-value"}`, "application/json", ErrReply},
		{"oversized", 200, strings.Repeat(" ", MaxReplySize+1), "application/json", ErrReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", destination.URL)
				w.Header().Set("Content-Type", tc.ct)
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer s.Close()
			_, err := Fetch(context.Background(), s.URL, tlspin.Of(s.Certificate()), testDevice, server, psk)
			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), "echo-sensitive-value") {
				t.Fatalf("unexpected safe error: %v", err)
			}
		})
	}
	if redirected.Load() != 0 {
		t.Fatal("credential request followed redirect")
	}
}

func TestCatalogRefusalRequiresConsoleChallengeAndUnambiguousBody(t *testing.T) {
	const realm = `Bearer realm="lazywolf-device-catalog"`
	const denied = `{"error":"device_unauthorized","message":"echo-sensitive-value"}`
	const jsonType = "application/json; charset=utf-8"
	psk, server := testKeys()
	for _, tc := range []struct {
		name       string
		status     int
		challenges []string
		ct, body   string
		confirmed  bool
	}{
		{"console", 401, []string{realm}, jsonType, denied, true},
		{"without message", 401, []string{realm}, jsonType, `{"error":"device_unauthorized"}`, true},
		{"forbidden", 403, []string{realm}, jsonType, denied, false},
		{"no challenge", 401, nil, jsonType, denied, false},
		{"other realm", 401, []string{`Bearer realm="lazywolf"`}, jsonType, denied, false},
		{"multiple challenges", 401, []string{realm, realm}, jsonType, denied, false},
		{"login page", 401, []string{realm}, "text/html", denied, false},
		{"other code", 401, []string{realm}, jsonType, `{"error":"invalid_token"}`, false},
		{"duplicate", 401, []string{realm}, jsonType, `{"error":"other","error":"device_unauthorized"}`, false},
		{"different field", 401, []string{realm}, jsonType, `{"Error":"device_unauthorized"}`, false},
		{"trailing", 401, []string{realm}, jsonType, denied + "{}", false},
		{"truncated", 401, []string{realm}, jsonType, denied[:len(denied)-1], false},
		{"oversized", 401, []string{realm}, jsonType, denied + strings.Repeat(" ", 1024), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, challenge := range tc.challenges {
					w.Header().Add("WWW-Authenticate", challenge)
				}
				w.Header().Set("Content-Type", tc.ct)
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer s.Close()
			_, err := Fetch(t.Context(), s.URL, tlspin.Of(s.Certificate()), testDevice, server, psk)
			if !errors.Is(err, ErrAuth) || errors.Is(err, ErrDeviceUnauthorized) != tc.confirmed ||
				strings.Contains(err.Error(), "echo-sensitive-value") {
				t.Fatalf("wrong refusal classification: %v", err)
			}
		})
	}
}

func TestCanceledFetchIsBounded(t *testing.T) {
	psk, server := testKeys()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Fetch(ctx, s.URL, tlspin.Of(s.Certificate()), testDevice, server, psk)
	if !errors.Is(err, ErrUnavailable) || time.Since(start) > time.Second {
		t.Fatal("request did not cancel promptly")
	}
}

func TestConnectPathValidation(t *testing.T) {
	r := exampleReply()
	r.ConnectPath = "enhanced"
	if err := r.Validate(); err != nil {
		t.Fatalf("enhanced: %v", err)
	}
	r.ConnectPath = "direct"
	if err := r.Validate(); err != nil {
		t.Fatalf("direct: %v", err)
	}
	r.ConnectPath = "fallback"
	if err := r.Validate(); err == nil {
		t.Fatal("bad connect_path accepted")
	}
}

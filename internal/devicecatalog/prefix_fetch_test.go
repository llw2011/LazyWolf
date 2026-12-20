package devicecatalog

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"lazywolf/internal/tlspin"
)

func TestFetchFallsBackToPublicAPIPrefixOn404(t *testing.T) {
	psk, server := testKeys()
	var root, prefixed int
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case Path:
			root++
			w.Header().Set("Content-Type", "text/html")
			http.Error(w, "404 Not Found", http.StatusNotFound)
		case PublicAPIPrefix + Path:
			prefixed++
			if r.Header.Get(DeviceHeader) != testDevice {
				t.Error("fallback dropped device header")
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(exampleReply())
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	r, used, err := FetchWithPrefix(context.Background(), s.URL, "", tlspin.Of(s.Certificate()), testDevice, server, psk)
	if err != nil || used != PublicAPIPrefix || len(r.Services) != 1 || root != 1 || prefixed != 1 {
		t.Fatalf("fallback: err=%v used=%q services=%d root=%d prefixed=%d", err, used, len(r.Services), root, prefixed)
	}
}

func TestFetchDoesNotFallbackOn401(t *testing.T) {
	psk, server := testKeys()
	var root, prefixed int
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case Path:
			root++
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"error":"device_unauthorized"}`, http.StatusUnauthorized)
		default:
			prefixed++
			t.Errorf("unexpected fallback path %s", r.URL.Path)
		}
	}))
	defer s.Close()
	_, used, err := FetchWithPrefix(context.Background(), s.URL, "", tlspin.Of(s.Certificate()), testDevice, server, psk)
	if !errors.Is(err, ErrAuth) || used != "" || root != 1 || prefixed != 0 {
		t.Fatalf("401 fallback: err=%v used=%q root=%d prefixed=%d", err, used, root, prefixed)
	}
}

func TestFetchRootSuccessDoesNotTryPrefix(t *testing.T) {
	psk, server := testKeys()
	var root, prefixed int
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case Path:
			root++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(exampleReply())
		default:
			prefixed++
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer s.Close()
	r, used, err := FetchWithPrefix(context.Background(), s.URL, "", tlspin.Of(s.Certificate()), testDevice, server, psk)
	if err != nil || used != "" || len(r.Services) != 1 || root != 1 || prefixed != 0 {
		t.Fatalf("root success: err=%v used=%q root=%d prefixed=%d", err, used, root, prefixed)
	}
}

func TestFetchWithStoredPrefixSkipsRoot(t *testing.T) {
	psk, server := testKeys()
	var root, prefixed int
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case Path:
			root++
			t.Error("stored prefix still hit root /api")
			http.NotFound(w, r)
		case PublicAPIPrefix + Path:
			prefixed++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(exampleReply())
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	r, used, err := FetchWithPrefix(context.Background(), s.URL, PublicAPIPrefix, tlspin.Of(s.Certificate()), testDevice, server, psk)
	if err != nil || used != PublicAPIPrefix || len(r.Services) != 1 || root != 0 || prefixed != 1 {
		t.Fatalf("stored prefix: err=%v used=%q root=%d prefixed=%d", err, used, root, prefixed)
	}
}

func TestFetchWithPrefixRejectsUnknownPrefix(t *testing.T) {
	psk, server := testKeys()
	var pin tlspin.Pin
	pin[0] = 1
	_, _, err := FetchWithPrefix(context.Background(), "https://example.test:8443", "/elsewhere", pin, testDevice, server, psk)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unknown prefix: %v", err)
	}
}

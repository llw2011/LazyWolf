package claimclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

// The TLS listener is allocated by httptest on 127.0.0.1 only.
func TestClaimFailureKinds(t *testing.T) {
	pubKey, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer pubKey.Zero()
	pub, _ := pubKey.PublicKey()
	serverKey, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer serverKey.Zero()
	serverPub, _ := serverKey.PublicKey()
	psk, err := keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	pskText := psk.AppendBase64(nil)
	defer clear(pskText)
	token := strings.Repeat("A", TokenLen)
	for _, tc := range []struct {
		name, special string
		get, post     int
		want          FailureKind
	}{
		{"probe gone", "", 404, 0, FailureGone},
		{"probe throttled", "", 429, 0, FailureThrottled},
		{"probe unavailable", "", 503, 0, FailureUnused},
		{"probe old server", "old", 200, 0, FailureOldServer},
		{"post gone", "", 200, 404, FailureGone},
		{"post throttled", "", 200, 429, FailureThrottled},
		{"post rejected", "", 200, 400, FailureNone},
		{"post forbidden", "", 200, 403, FailureNone},
		{"post unavailable", "", 200, 503, FailureNone},
		{"post unknown status", "", 200, 500, FailureUncertain},
		{"probe disconnected", "drop-get", 200, 0, FailureUnused},
		{"post disconnected", "drop-post", 200, 200, FailureUncertain},
		{"bad reply type", "type", 200, 200, FailureReply},
		{"server generated key", "octet", 200, 200, FailureReply},
		{"bad reply JSON", "json", 200, 200, FailureReply},
		{"truncated valid JSON", "truncated", 200, 200, FailureReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					if tc.special == "drop-get" {
						conn, _, _ := w.(http.Hijacker).Hijack()
						conn.Close()
						return
					}
					if tc.special != "old" {
						w.Header().Set(ModeHeader, ModeClientKey)
					}
					w.WriteHeader(tc.get)
					return
				}
				posts.Add(1)
				if tc.special == "drop-post" {
					conn, _, _ := w.(http.Hijacker).Hijack()
					conn.Close()
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch tc.special {
				case "type":
					w.Header().Set("Content-Type", "text/plain")
				case "octet":
					w.Header().Set("Content-Type", "application/octet-stream")
				case "truncated":
					w.Header().Set("Content-Length", "60000")
				}
				w.WriteHeader(tc.post)
				if tc.special == "truncated" {
					json.NewEncoder(w).Encode(map[string]any{
						"format": ReplyFormat, "public_key": pub.String(),
						"device":  map[string]string{"id": "test-device", "name": "test"},
						"address": "10.66.66.4/32", "server_public_key": serverPub.String(),
						"preshared_key": string(pskText), "allowed_ips": []string{"10.66.67.0/24"},
						"endpoints": []string{"127.0.0.1:51888"},
					})
					return
				}
				io.WriteString(w, "not JSON")
			}))
			srv.Config.ErrorLog = nil
			srv.StartTLS()
			defer srv.Close()
			link, err := ParseLink(srv.URL + "/claim/" + token)
			if err != nil {
				t.Fatal(err)
			}
			hc, err := NewHTTPClient(tlspin.Of(srv.Certificate()), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ClaimKey(context.Background(), hc, link, pub)
			if !errors.Is(err, ErrClaim) || FailureOf(err) != tc.want {
				t.Fatalf("failure kind %d, want %d (is claim: %t)", FailureOf(err), tc.want, errors.Is(err, ErrClaim))
			}
			if strings.Contains(err.Error(), token) {
				t.Fatal("error leaked token")
			}
			if tc.post == 0 && posts.Load() != 0 {
				t.Fatal("failed probe still sent a POST")
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFailureAfterConnectionIsConservative(t *testing.T) {
	link, _ := ParseLink("https://127.0.0.1:1/claim/" + strings.Repeat("A", TokenLen))
	for _, connected := range []bool{false, true} {
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			trace := httptrace.ContextClientTrace(r.Context())
			if connected {
				trace.GotConn(httptrace.GotConnInfo{})
				if trace.WroteRequest != nil {
					trace.WroteRequest(httptrace.WroteRequestInfo{Err: io.ErrClosedPipe})
				}
			}
			return nil, io.ErrClosedPipe
		})}
		req, _ := http.NewRequest(http.MethodPost, link.url(), strings.NewReader("confirm=1"))
		_, err := send(hc, req, link, true)
		want := FailureUnused
		if connected {
			want = FailureUncertain
		}
		if FailureOf(err) != want || !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("connected %t: kind %d, want %d", connected, FailureOf(err), want)
		}
	}
}

func TestFailureClassificationSurvivesRedaction(t *testing.T) {
	token := strings.Repeat("A", TokenLen)
	link, _ := ParseLink("https://127.0.0.1:1/claim/" + token)
	err := link.Scrub(classified(FailureUncertain, fmt.Errorf("%w: echoed %s", ErrClaim, token)))
	if FailureOf(err) != FailureUncertain || !errors.Is(err, ErrClaim) || strings.Contains(err.Error(), token) {
		t.Fatal("redaction lost classification, sentinel or token safety")
	}
}

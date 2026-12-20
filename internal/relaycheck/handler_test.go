package relaycheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Synthetic public identity only. All dials are intercepted in tests.
var testPeer = netip.MustParseAddr("8.8.8.8")

func TestPublicIPv4(t *testing.T) {
	if !IsPublic(testPeer) {
		t.Fatal("rejected public IPv4")
	}
	for _, raw := range []string{"0.12.34.56", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1",
		"100.64.0.1", "100.127.255.255", "169.254.169.254", "192.0.0.9", "192.0.2.1", "192.88.99.1",
		"198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::ffff:8.8.8.8", "::1", "2001:4860:4860::8888"} {
		if IsPublic(netip.MustParseAddr(raw)) {
			t.Errorf("unsafe destination accepted: %s", raw)
		}
	}
}

func checkRequest() *http.Request {
	var key secret
	rand.Read(key[:])
	r := httptest.NewRequest(http.MethodPost, "/check", bytes.NewReader(key[:]))
	r.RemoteAddr, r.Host = "127.0.0.1:12345", "lw-reach.local"
	r.Header.Set(peerHeader, testPeer.String())
	r.Header.Set("Content-Type", mediaType)
	r.Header.Set(proofHeader, hex.EncodeToString(key.mac("exit", 0, testPeer.AsSlice())))
	return r
}

func TestRejectWithoutCallback(t *testing.T) {
	for name, mutate := range map[string]func(*http.Request){
		"not loopback":    func(r *http.Request) { r.RemoteAddr = "8.8.8.8:443" },
		"loopback alias":  func(r *http.Request) { r.RemoteAddr = "127.0.0.2:12345" },
		"wrong host":      func(r *http.Request) { r.Host = "other.example" },
		"get":             func(r *http.Request) { r.Method = http.MethodGet },
		"query":           func(r *http.Request) { r.RequestURI = "/check?port=80" },
		"alternate path":  func(r *http.Request) { r.RequestURI = "/check/" },
		"bad media":       func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		"duplicate media": func(r *http.Request) { r.Header.Add("Content-Type", mediaType) },
		"chunked":         func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"compressed":      func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		"wrong length":    func(r *http.Request) { r.ContentLength = 31 },
		"too long":        func(r *http.Request) { r.Body = io.NopCloser(bytes.NewReader(make([]byte, 33))) },
		"empty body":      func(r *http.Request) { r.Body = http.NoBody },
		"duplicate peer":  func(r *http.Request) { r.Header.Add(peerHeader, testPeer.String()) },
		"private":         func(r *http.Request) { r.Header.Set(peerHeader, "10.0.0.1") },
		"hostname":        func(r *http.Request) { r.Header.Set(peerHeader, "other.example") },
		"custom port":     func(r *http.Request) { r.Header.Set(peerHeader, "8.8.8.8:80") },
		"changed exit":    func(r *http.Request) { r.Header.Set(peerHeader, "8.8.4.4") },
		"duplicate proof": func(r *http.Request) { r.Header.Add(proofHeader, r.Header.Get(proofHeader)) },
		"missing proof":   func(r *http.Request) { r.Header.Del(proofHeader) },
		"incorrect proof": func(r *http.Request) { r.Header.Set(proofHeader, strings.Repeat("a", 64)) },
		"forwarded": func(r *http.Request) {
			r.Header.Del(peerHeader)
			r.Header.Set("X-Real-IP", testPeer.String())
			r.Header.Set("X-Forwarded-For", testPeer.String())
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := NewHandler().(*handler)
			h.dial = func(context.Context, string, string) (net.Conn, error) {
				t.Error("attempted a callback")
				return nil, errors.New("unexpected dial")
			}
			req, w := checkRequest(), httptest.NewRecorder()
			mutate(req)
			h.ServeHTTP(w, req)
			if w.Code < 400 || w.Body.Len() != 0 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Errorf("unexpected response: status %d, %d bytes", w.Code, w.Body.Len())
			}
		})
	}
}

func TestAdmissionLimits(t *testing.T) {
	h := NewHandler().(*handler)
	now := time.Unix(100, 0)
	for n := range maxConcurrent {
		ip := netip.AddrFrom4([4]byte{8, 8, 8, byte(n + 1)})
		if n == perSecond {
			if h.admit(ip, now) {
				t.Fatal("no global limit")
			}
			now = now.Add(time.Second)
		}
		if !h.admit(ip, now) || h.admit(ip, now) {
			t.Fatal("per-IP limit")
		}
	}
	if h.admit(netip.MustParseAddr("8.8.4.4"), now) {
		t.Fatal("no concurrency limit")
	}
	for range maxConcurrent {
		h.release()
	}
	if !h.admit(testPeer, now.Add(cooldown)) || len(h.next) != 1 {
		t.Fatal("expired addresses retained")
	}
}

func TestEchoCannotValidate(t *testing.T) {
	h := NewHandler().(*handler)
	var calls atomic.Int32
	h.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		calls.Add(1)
		c, other := net.Pipe()
		go func() {
			defer other.Close()
			challenge := make([]byte, 64)
			if _, err := io.ReadFull(other, challenge); err == nil {
				other.Write(challenge[32:])
			}
		}()
		return c, nil
	}
	for _, code := range []int{http.StatusOK, http.StatusTooManyRequests} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, checkRequest())
		if w.Code != code || calls.Load() != 2 {
			t.Fatalf("status=%d calls=%d", w.Code, calls.Load())
		}
		if code == http.StatusOK && (w.Body.Len() != 33 || w.Body.Bytes()[0] != 0) {
			t.Fatal("echo accepted")
		}
	}
}

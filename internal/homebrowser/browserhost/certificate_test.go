package browserhost

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/homebrowser"
)

// Use one ephemeral loopback port throughout. After the cleartext redirect
// the listener switches to TLS, as an HTTPS-only appliance might do.
func TestBrowserWindowUpgradeReview(t *testing.T) {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	deadline := time.Now().Add(5 * time.Second)
	_ = l.SetDeadline(deadline)
	result := make(chan error, 1)
	go func() { result <- CheckWindow(t.Context(), "http://"+addr+"/") }()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(deadline)
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		t.Fatal(err)
	}
	req.Body.Close()
	if req.Method != "GET" || req.RequestURI != "/" || req.Host != addr {
		t.Fatal("unexpected redirect request")
	}
	s := &httptest.Server{Listener: l, Config: &http.Server{
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("sent HTTP over an unreviewed upgrade")
		}),
	}}
	s.StartTLS()
	defer s.Close()
	if _, err = fmt.Fprintf(c, "HTTP/1.1 301 Moved Permanently\r\nLocation: https://%s/\r\nContent-Length: 0\r\n\r\n", addr); err != nil {
		t.Fatal(err)
	}
	var review *CertificateError
	if err = <-result; !errors.As(err, &review) || review.Host != "127.0.0.1" || int(review.Port) != l.Addr().(*net.TCPAddr).Port {
		t.Fatal("missing certificate review after protocol upgrade", err)
	}
}

// Like an appliance, this server has no trusted issuer and its certificate
// names a host other than the literal IP used to reach it.
func applianceTLS(t *testing.T, before, after time.Time, serve http.HandlerFunc) (string, string) {
	t.Helper()
	return startApplianceTLS(t, &tls.Config{Certificates: []tls.Certificate{applianceLeaf(t, before, after)}}, serve)
}

func applianceLeaf(t *testing.T, before, after time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: before, NotAfter: after,
		DNSNames: []string{"device.invalid"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startApplianceTLS(t *testing.T, cfg *tls.Config, serve http.HandlerFunc) (string, string) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{
		Listener: l, Config: &http.Server{Handler: serve, ErrorLog: log.New(io.Discard, "", 0)},
		TLS: cfg,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	sum := sha256.Sum256(cfg.Certificates[0].Certificate[0])
	return server.URL, hex.EncodeToString(sum[:])
}

// The first handshake authenticates the landing page. A second handshake
// for its script either sees a different leaf or receives an ordinary 404.
func dashboardAssetFixture(t *testing.T, replace bool) homebrowser.Policy {
	t.Helper()
	now := time.Now()
	certificate := func() *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{applianceLeaf(t, now.Add(-time.Hour), now.Add(time.Hour))}}
	}
	first, next := certificate(), certificate()
	var handshakes, requests atomic.Int32
	first.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if handshakes.Add(1) > 1 && replace {
			return next, nil
		}
		return nil, nil
	}
	start, pin := startApplianceTLS(t, first, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<!doctype html><body>Previous chart<script src="/chart.js"></script>`)
			return
		}
		http.NotFound(w, r)
	})
	t.Cleanup(func() {
		want := int32(2)
		if replace {
			want = 1
		}
		if handshakes.Load() != 2 || requests.Load() != want {
			t.Errorf("unexpected handshakes/HTTP requests: %d/%d", handshakes.Load(), requests.Load())
		}
	})
	p, err := homebrowser.NewDashboardPolicy(start)
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithCertificateSHA256(pin, false)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDashboardAssetCertificate(t *testing.T) {
	for _, replace := range []bool{true, false} {
		p := dashboardAssetFixture(t, replace)
		_, site, _, err := dynamicPage(t.Context(), p)
		if err != nil {
			t.Fatal(err)
		}
		_, data, err := site.load(t.Context(), "/chart.js", "Script")
		var review *CertificateError
		if data != nil || !errors.Is(err, errPage) || errors.As(err, &review) ||
			errors.Is(err, homebrowser.ErrRevoked) != replace || errors.Is(err, ErrPageTLS) != replace {
			t.Fatalf("incorrect handling of dashboard asset, changed leaf=%t: %v", replace, err)
		}
	}
}

func TestBrowserWindowCertificateReview(t *testing.T) {
	var requests atomic.Int32
	now := time.Now()
	start, pin := applianceTLS(t, now.Add(-time.Hour), now.Add(time.Hour), func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.TLS == nil || r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
			t.Error("unexpected transport or forwarded credentials")
		}
		switch r.RequestURI {
		case "/":
			w.Header().Set("Set-Cookie", "ignored=1")
			http.Redirect(w, r, "/ui/start?q=1", http.StatusFound)
		case "/ui/start?q=1":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>ready</html>")
		case "/ui/theme.css":
			w.Header().Set("Content-Type", "text/css")
			_, _ = io.WriteString(w, "*{}")
		default:
			t.Error("unexpected path")
		}
	})
	wrong := strings.Repeat("1", 64)
	for _, supplied := range []string{"", wrong} {
		var review *CertificateError
		final, err := InspectWindow(t.Context(), start, supplied, false)
		if !errors.As(err, &review) || !errors.Is(err, ErrPageTLS) || final != "" ||
			review.Host != "127.0.0.1" || review.Port == 0 || review.SHA256 != pin ||
			review.Expired || review.NotYetValid || review.Changed != (supplied != "") ||
			review.ValidUntil != now.Add(time.Hour).UTC().Format(time.DateOnly) ||
			strings.Contains(err.Error(), pin) || strings.Contains(err.Error(), review.Host) {
			t.Fatalf("wrong review or sensitive error: %v", err)
		}
	}
	if _, err := InspectWindow(t.Context(), start, pin, true); !errors.Is(err, ErrPageTLS) {
		t.Fatal("could authorize future expiry")
	}
	if requests.Load() != 0 {
		t.Fatal("sent an HTTP request before certificate approval")
	}
	final, err := InspectWindow(t.Context(), start, pin, false)
	if err != nil || final != start+"/ui/start?q=1" || requests.Load() != 2 {
		t.Fatal("redirect or verification failed", err)
	}
	p, err := homebrowser.NewDynamicPolicy(start)
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithCertificateSHA256(pin, false)
	if err != nil {
		t.Fatal(err)
	}
	page, site, path, err := dynamicPage(t.Context(), p)
	if err != nil || path != "/ui/start" || string(page) != "<html>ready</html>" || site.policy.StartURL() != start+"/" {
		t.Fatal("wrong dynamic origin or path", err)
	}
	if _, b, err := site.load(t.Context(), "/ui/theme.css", "Stylesheet"); err != nil || string(b) != "*{}" {
		t.Fatal("pinned resource unavailable", err)
	}
	bad, _ := homebrowser.NewDynamicPolicy(start)
	bad, err = bad.WithCertificateSHA256(wrong, false)
	if err != nil {
		t.Fatal(err)
	}
	other, err := newSite(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, b, err := other.load(t.Context(), "/ui/theme.css", "Stylesheet"); err == nil || b != nil || requests.Load() != 5 {
		t.Fatal("resource bypassed the window certificate check")
	}
}

func TestBrowserWindowCertificateTime(t *testing.T) {
	now := time.Now()
	for _, expired := range []bool{true, false} {
		var requests atomic.Int32
		before, after := now.Add(time.Hour), now.Add(2*time.Hour)
		if expired {
			before, after = now.Add(-2*time.Hour), now.Add(-time.Hour)
		}
		start, pin := applianceTLS(t, before, after, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>appliance</html>")
		})
		for _, tc := range []struct {
			pin          string
			allowExpired bool
		}{
			{"", false}, {pin, false}, {strings.Repeat("1", 64), true},
		} {
			var review *CertificateError
			final, err := InspectWindow(t.Context(), start, tc.pin, tc.allowExpired)
			if final != "" || !errors.As(err, &review) || review.Expired != expired || review.NotYetValid == expired || requests.Load() != 0 {
				t.Fatal("incorrect certificate time handling", err)
			}
		}
		_, err := InspectWindow(t.Context(), start, pin, true)
		if expired && (err != nil || requests.Load() != 1) || !expired && (!errors.Is(err, ErrPageTLS) || requests.Load() != 0) {
			t.Fatal("expiry exception was not bound to an already expired leaf", err)
		}
	}
}

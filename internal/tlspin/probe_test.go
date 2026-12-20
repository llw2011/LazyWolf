package tlspin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestProbeReturnsLeafPin(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cert, err := Probe(ctx, u.Host, u.Hostname())
	if err != nil {
		t.Fatal(err)
	}
	if Of(cert) != Of(srv.Certificate()) {
		t.Fatalf("pin %s, want %s", Of(cert), Of(srv.Certificate()))
	}
}

func TestProbeRequiresServerName(t *testing.T) {
	if _, err := Probe(context.Background(), "127.0.0.1:1", ""); err == nil {
		t.Fatal("expected error")
	}
}

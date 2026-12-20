package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"lazywolf/internal/devicecatalog"
)

func publishedFrontDoor(c *Config) {
	c.Hosts = append(append([]string{}, c.Hosts...), "example.test:8443", "example.test:443")
}

func parseClaimAPIPrefix(t *testing.T, w *httptest.ResponseRecorder) (testClaimReply, string) {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("claim: %d %s", w.Code, w.Body.String())
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	prefix := ""
	if raw, ok := fields["api_prefix"]; ok {
		if err := json.Unmarshal(raw, &prefix); err != nil {
			t.Fatal(err)
		}
	}
	var rep testClaimReply
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	return rep, prefix
}

func TestClaimDirectListenPortOmitsAPIPrefix(t *testing.T) {
	ts, d := claimTS(t)
	c := ts.openClaim(d.ID, "link")
	_, pub := newPub(t)
	_, prefix := parseClaimAPIPrefix(t, ts.clientKeyReq(c.Path, keyForm(pub.String())))
	if prefix != "" {
		t.Fatalf("direct listen port advertised %q", prefix)
	}
}

func TestClaimPublishedFrontDoorAdvertisesAPIPrefix(t *testing.T) {
	ts, d := claimTS(t, publishedFrontDoor)
	c := ts.openClaim(d.ID, "link")
	_, pub := newPub(t)
	w := ts.clientKeyReq(c.Path, keyForm(pub.String()), func(r *http.Request) {
		r.Host = "example.test:8443"
	})
	rep, prefix := parseClaimAPIPrefix(t, w)
	if prefix != devicecatalog.PublicAPIPrefix || rep.APIPrefix != devicecatalog.PublicAPIPrefix || rep.CatalogVersion != 1 {
		t.Fatalf("published front door: prefix=%q catalog=%d body=%s", prefix, rep.CatalogVersion, w.Body.String())
	}
}

func TestClaimIgnoresUntrustedForwardedPort(t *testing.T) {
	ts, d := claimTS(t, publishedFrontDoor)
	c := ts.openClaim(d.ID, "link")
	_, pub := newPub(t)
	_, prefix := parseClaimAPIPrefix(t, ts.clientKeyReq(c.Path, keyForm(pub.String()), func(r *http.Request) {
		r.Header.Set("X-Forwarded-Port", "8443")
	}))
	if prefix != "" {
		t.Fatalf("untrusted X-Forwarded-Port advertised %q", prefix)
	}
}

func TestClaimTrustsLoopbackForwardedPort(t *testing.T) {
	ts, d := claimTS(t, publishedFrontDoor)
	c := ts.openClaim(d.ID, "link")
	_, pub := newPub(t)
	_, prefix := parseClaimAPIPrefix(t, ts.clientKeyReq(c.Path, keyForm(pub.String()), func(r *http.Request) {
		r.RemoteAddr = "127.0.0.1:50000"
		r.Header.Set("X-Forwarded-Port", "8443")
	}))
	if prefix != devicecatalog.PublicAPIPrefix {
		t.Fatalf("loopback X-Forwarded-Port: %q", prefix)
	}
}

func TestClaimHTTPSDefaultPortAdvertisesAPIPrefix(t *testing.T) {
	ts, d := claimTS(t, publishedFrontDoor)
	c := ts.openClaim(d.ID, "link")
	_, pub := newPub(t)
	_, prefix := parseClaimAPIPrefix(t, ts.clientKeyReq(c.Path, keyForm(pub.String()), func(r *http.Request) {
		r.Host = "example.test"
	}))
	if prefix != devicecatalog.PublicAPIPrefix {
		t.Fatalf("https default published port: %q", prefix)
	}
}

func TestConsoleListenPortIsLoopbackOnly(t *testing.T) {
	if got := consoleListenPort([]string{"127.0.0.1:7660", "localhost:7660"}); got != 7660 {
		t.Fatalf("loopback listen port: %d", got)
	}
	if got := consoleListenPort([]string{"example.test:8443"}); got != 0 {
		t.Fatalf("non-loopback host used as listen port: %d", got)
	}
	if got := consoleListenPort([]string{"127.0.0.1:7660", "127.0.0.1:7661"}); got != 0 {
		t.Fatalf("disagreeing loopback ports: %d", got)
	}
}

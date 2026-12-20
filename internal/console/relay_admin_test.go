package console

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"testing"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

func TestRelayAdminIsLocalAndSessionOnly(t *testing.T) {
	const code = "single-use-code"
	var events []audit.AuditEvent
	var calls int
	var status RelayStatus
	ts := newTS(t, true, withAudit(&events), func(cfg *Config) {
		cfg.TLS = true
		cfg.Hosts = append(cfg.Hosts, "home.example:7660")
		cfg.RelayAdmin = func(_ context.Context, req RelayRequest) (RelayStatus, error) {
			calls++
			switch req.Action {
			case "status":
			case "pair":
				if req.Address != "relay.example:443" || req.Code != code {
					return RelayStatus{}, errors.New("rejected: " + req.Code)
				}
				status = RelayStatus{Address: req.Address, Online: true}
			case "disconnect":
				status = RelayStatus{}
			default:
				t.Fatal("unknown action reached manager")
			}
			return status, nil
		}
	})
	defer ts.srv.Close()
	secure := func(r *http.Request) {
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Origin", "https://"+r.Host)
	}
	pair := RelayRequest{Action: "pair", Code: code, Address: "relay.example"}
	want(t, ts.req("GET", relayAdminPath, nil, secure), 401, "unauthenticated")
	ts.login()
	if body[settingsView](t, ts.req("GET", "/api/settings", nil, secure)).RelayAdmin {
		t.Fatal("direct mode exposed relay settings")
	}
	want(t, ts.req("POST", relayAdminPath, pair, secure), 403, "forbidden")
	set := ts.st.Settings()
	set.ConnectPath = store.ConnectPathEnhanced
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if !body[settingsView](t, ts.req("GET", "/api/settings", nil, secure)).RelayAdmin {
		t.Fatal("local enhanced settings omitted relay controls")
	}
	for _, mod := range []func(*http.Request){
		func(r *http.Request) { r.RemoteAddr = "192.0.2.4:54321" },
		func(r *http.Request) { r.Host = "home.example:7660" },
		func(r *http.Request) { r.Host = "localhost:7660" },
		func(r *http.Request) { r.TLS = nil },
		func(r *http.Request) { r.Header.Set("Forwarded", "proto=https") },
		func(r *http.Request) { r.Header.Set("X-Forwarded-For", "127.0.0.1") },
		func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "127.0.0.1:7660") },
		func(r *http.Request) { r.Header.Set("Via", "proxy") },
	} {
		if body[settingsView](t, ts.req("GET", "/api/settings", nil, secure, mod)).RelayAdmin {
			t.Fatal("nonlocal control exposed")
		}
		want(t, ts.req("GET", relayAdminPath, nil, secure, mod), 403, "forbidden")
	}
	_, agent := createToken(t, ts, "operator", []string{store.ScopeControl})
	want(t, ts.req("POST", relayAdminPath, pair, secure, bearer(agent)), 403, "forbidden")
	want(t, ts.req("POST", relayAdminPath, pair, secure, noHeader(CSRFHeader)), 403, "csrf")
	want(t, ts.req("GET", relayAdminPath+"?status", nil, secure), 400, "bad_request")
	want(t, ts.req("POST", relayAdminPath, RelayRequest{Action: "status"}, secure), 400, "bad_request")
	want(t, ts.req("POST", relayAdminPath, RelayRequest{Action: "disconnect", Code: code}, secure), 400, "bad_request")
	for _, bad := range []string{"", "https://relay.example/", "127.0.0.1:7660", "relay.example:0", "foo:443/test"} {
		want(t, ts.req("POST", relayAdminPath, RelayRequest{Action: "pair", Code: code, Address: bad}, secure), 400, "relay_invalid")
	}
	if calls != 0 {
		t.Fatal("rejected request reached pairing manager")
	}
	failure := ts.req("POST", relayAdminPath, RelayRequest{Action: "pair", Code: code + "-bad", Address: "relay.example"}, secure)
	want(t, failure, 503, "relay_pair_failed")
	if strings.Contains(failure.Body.String(), code) {
		t.Fatal("error leaked a credential")
	}
	p := ts.req("POST", relayAdminPath, pair, secure)
	want(t, p, 200, "")
	if strings.Contains(p.Body.String(), code) || !body[RelayStatus](t, p).Online {
		t.Fatal("invalid pairing response")
	}
	if got := body[RelayStatus](t, ts.req("GET", relayAdminPath, nil, secure)); got.Address != "relay.example:443" || !got.Online {
		t.Fatal("missing relay status")
	}
	disconnected := ts.req("POST", relayAdminPath, RelayRequest{Action: "disconnect"}, secure)
	if got := body[RelayStatus](t, disconnected); got.Address != "" || got.Online || calls != 4 {
		t.Fatal("missing disconnect")
	}
	last := events[len(events)-1]
	if last.Action != audit.ActionSettingsUpdate || last.Outcome != audit.OutcomeSuccess || strings.Contains(ts.logs.String(), code) {
		t.Fatal("unexpected audit or leaked pairing code")
	}
}

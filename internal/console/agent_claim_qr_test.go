package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	qrcode "github.com/skip2/go-qrcode"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/store"
)

func issueAgentQR(t *testing.T, ts *tsrv, device, secret, host, pin string) createdClaim {
	t.Helper()
	w := ts.req("POST", "/lazywolf/api/devices/"+device+"/claims", map[string]string{"kind": "qr"}, bearer(secret))
	var c createdClaim
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &c) != nil {
		t.Fatalf("missing invitation, HTTP %d", w.Code)
	}
	if !c.AppOnly || c.Kind != "link" || !claimOpen(t, ts, c.ID) || len(c.URLs) != 1 || len(c.QRs) != 1 ||
		c.TLS == nil || c.TLS.SPKISHA256 != pin || c.URLs[0] != "https://"+host+c.Path {
		t.Fatal("invitation is not one app-only link to the expected host")
	}
	qr := c.QRs[0]
	parsed, err := claimuri.Parse(qr.URI)
	if err != nil || parsed.SPKI != pin || parsed.URL != c.URLs[0] || qr.URL != parsed.URL || qr.Loopback {
		t.Fatal("wrong QR address or pin")
	}
	if _, err := png.Decode(bytes.NewReader(qr.PNG)); err != nil {
		t.Fatal("invalid invitation PNG")
	}
	reference, err := qrcode.New(qr.URI, qrcode.Medium)
	if err != nil {
		t.Fatal("invalid QR content")
	}
	wantPNG, err := reference.PNG(-6)
	if err != nil || !bytes.Equal(qr.PNG, wantPNG) {
		t.Fatal("PNG did not encode the pinned claim URI")
	}
	for _, field := range []string{"config", "private_key", "preshared_key", "token_hash"} {
		if strings.Contains(w.Body.String(), `"`+field+`"`) {
			t.Fatal("creation disclosed sensitive fields")
		}
	}
	want(t, ts.req("POST", "/api/claims/"+c.ID+"/deliver", nil, bearer(secret)), 403, "forbidden")
	issued := strings.TrimPrefix(c.Path, claimPrefix)
	if !validTokenFormat(issued) || strings.Contains(ts.logs.String(), issued) ||
		strings.Contains(ts.req("GET", "/api/claims", nil).Body.String(), issued) {
		t.Fatal("invalid invitation or secret appeared outside its creation response")
	}
	scanDir(t, ts.dir, []byte(issued))
	return c
}

func TestAgentQRCanceledDuringPinLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ts, d := claimTS(t, func(c *Config) {
		c.TLS = true
		c.Hosts = append(c.Hosts, "home.example:8443")
		c.CertForURL = func(string) (*TLSInfo, error) {
			cancel()
			return &TLSInfo{SPKISHA256: strings.Repeat("ab", 32)}, nil
		}
	})
	defer ts.srv.Close()
	_, secret := createToken(t, ts, "sender", []string{store.ScopeInvite})
	first := ts.openClaim(d.ID, "qr")
	w := ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "qr"}, bearer(secret),
		func(r *http.Request) { *r = *r.WithContext(ctx) })
	if w.Code != 408 || !claimOpen(t, ts, first.ID) {
		t.Fatal("request canceled during pin lookup should preserve the existing invitation")
	}
}

func TestAgentQRPublicInviteClientKeyOnly(t *testing.T) {
	const host = "home.example:8443"
	pin := strings.Repeat("ab", 32)
	ts, d := claimTS(t, func(c *Config) {
		c.TLS = true
		c.TLSInfo = &TLSInfo{SPKISHA256: strings.Repeat("cd", 32)}
		c.Hosts = append(c.Hosts, "lan.example:7660", host)
		c.CertForURL = func(address string) (*TLSInfo, error) {
			if address != host {
				t.Fatal("unexpected certificate address")
			}
			return &TLSInfo{SPKISHA256: pin}, nil
		}
	})
	defer ts.srv.Close()
	_, secret := createToken(t, ts, "sender", []string{store.ScopeInvite})
	first := ts.openClaim(d.ID, "link")
	c := issueAgentQR(t, ts, d.ID, secret, host, pin)
	if claimOpen(t, ts, first.ID) {
		t.Fatal("successful reissue did not replace previous invitation")
	}
	page := ts.claimReq("GET", c.Path, "")
	if page.Code != 200 || page.Header().Get(claimModeHeader) != claimModeClientKey ||
		strings.Contains(page.Body.String(), "下载配置文件") {
		t.Fatal("claim page should offer client-key mode only")
	}
	if ts.claimReq("POST", c.Path, "confirm=1").Code < 400 || !claimOpen(t, ts, c.ID) {
		t.Fatal("config download was not blocked")
	}
	priv, pub := newPub(t)
	defer priv.Zero()
	form := keyForm(pub.String())
	w := ts.clientKeyReq(c.Path, form)
	if w.Code != 200 || strings.Contains(w.Body.String(), "private_key") || claimOpen(t, ts, c.ID) {
		t.Fatal("app claim failed")
	}
	got, err := ts.st.Device(d.ID)
	if err != nil || got.Status != store.StatusActive || got.PublicKey != pub.String() {
		t.Fatal("app public key was not activated")
	}
	if ts.clientKeyReq(c.Path, form).Code != 404 {
		t.Fatal("used app invite was not rejected")
	}
}

func TestAgentQRUnavailablePreservesInvite(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*Config)
	}{
		{"plain HTTP", func(c *Config) { c.TLS = false }},
		{"loopback only", func(c *Config) { c.Hosts = c.Hosts[:2] }},
		{"unknown pin", func(c *Config) { c.TLSInfo = nil }},
		{"encoder failed", func(c *Config) { c.QR = failQR{} }},
		{"public pin missing", func(c *Config) {
			c.Hosts = append(c.Hosts, "home.example:8443")
			c.CertForURL = func(string) (*TLSInfo, error) { return nil, errors.New("unavailable") }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, d := claimTS(t, func(c *Config) {
				c.TLS = true
				c.TLSInfo = &TLSInfo{SPKISHA256: strings.Repeat("ab", 32)}
				c.Hosts = append(c.Hosts, "lan.example:7660")
				tc.mod(c)
			})
			defer ts.srv.Close()
			_, secret := createToken(t, ts, "sender", []string{store.ScopeInvite})
			first := ts.openClaim(d.ID, "link")
			w := ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "qr"}, bearer(secret))
			if w.Code != 409 || !strings.Contains(w.Body.String(), "qr_unavailable") || strings.Contains(w.Body.String(), claimPrefix) {
				t.Fatalf("expected QR failure without claim data, HTTP %d", w.Code)
			}
			if !claimOpen(t, ts, first.ID) || len(ts.st.Claims()) != 1 {
				t.Fatal("failed issuance changed pending invitations")
			}
		})
	}
}

func TestAgentQRRelayEntry(t *testing.T) {
	const host = "relay.example:443"
	pin := strings.Repeat("ab", 32)
	ready := true
	ts, d := externalFixture(t, host, &TLSInfo{SPKISHA256: pin}, func() bool { return ready })
	set := ts.st.Settings()
	set.Endpoint = ""
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	_, secret := createToken(t, ts, "sender", []string{store.ScopeInvite})
	c := issueAgentQR(t, ts, d.ID, secret, host, pin)
	ready = false
	w := ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "qr"}, bearer(secret))
	if w.Code != 503 || !strings.Contains(w.Body.String(), "relay_unavailable") || !claimOpen(t, ts, c.ID) {
		t.Fatal("offline relay should preserve the existing invitation")
	}
	if ts.claimReq("GET", c.Path, "").Code != 404 || ts.st.Settings().Endpoint != "" {
		t.Fatal("relay-only invite reachable on admin host or changed direct settings")
	}
	ready = true
	priv, pub := newPub(t)
	defer priv.Zero()
	r := httptest.NewRequest(http.MethodPost, c.Path, strings.NewReader(keyForm(pub.String())))
	r.Host, r.TLS = host, &tls.ConnectionState{}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	ts.srv.DeviceHandler().ServeHTTP(w, r)
	if w.Code != 200 || claimOpen(t, ts, c.ID) {
		t.Fatal("relay-only app invitation failed")
	}
}

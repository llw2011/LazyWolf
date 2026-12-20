package lwmobile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

func TestCatalogClaimCapabilityAndOrigin(t *testing.T) {
	for _, version := range []int{0, 1, 2} {
		c := newConsole(t)
		c.catalogVersion = version
		c.deviceID = "dev_0123456789abcdef"
		psk := make([]byte, 32)
		out, err := claim(context.Background(), c.link(), c.pin.String(), "home", newKey(t), psk, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		p, err := parseProfile(out)
		if err != nil {
			t.Fatal(err)
		}
		if version == 1 {
			if p.ConsoleOrigin != c.srv.URL || p.CatalogVersion != 1 {
				t.Fatal("catalog origin not pinned claim origin")
			}
		} else if p.ConsoleOrigin != "" || p.CatalogVersion != 0 {
			t.Fatal("unsupported capability enabled")
		}
		clear(psk)
	}
}

func TestCatalogOldProfileAndMalformedMetadataWipePSK(t *testing.T) {
	psk := newKey(t)
	_, err := FetchServices(profileJSON(t, nil), psk)
	if codeOf(err) != CodeCatalogUnsupported || !isZero(psk) {
		t.Fatal("old profile must remain offline and wipe key")
	}
	for _, mod := range []func(map[string]any){
		func(m map[string]any) { m["catalog_version"] = 1 },
		func(m map[string]any) { m["console_origin"] = "https://example.test:7660" },
		func(m map[string]any) { m["catalog_version"] = 2 },
		func(m map[string]any) { m["private_key"] = "never-echo-secret" },
	} {
		psk := newKey(t)
		_, err := FetchServices(profileJSON(t, mod), psk)
		if codeOf(err) != CodeProfile || !isZero(psk) || strings.Contains(err.Error(), "never-echo-secret") {
			t.Fatal("invalid metadata accepted or echoed")
		}
	}
}

func TestCatalogBridgePinnedRequestRouteAndKeyCleanup(t *testing.T) {
	const id = "dev_0123456789abcdef"
	var key keys.PresharedKey
	for i := range key {
		key[i] = byte(i + 1)
	}
	token, _ := devicecatalog.DeriveToken(key, serverPub, id)
	var requests atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != devicecatalog.Path || r.Header.Get(devicecatalog.DeviceHeader) != id || r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) {
			t.Error("bridge sent wrong credential")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Purpose: devicecatalog.PurposeOffice, Services: []devicecatalog.Service{{ID: "svc_0123456789abcdef", Name: "SSH", VirtualIP: "10.66.67.2", Port: 22, Proto: "tcp"}}})
	}))
	defer s.Close()
	profile := func(allowed []string) string {
		return profileJSON(t, func(m map[string]any) {
			m["catalog_version"] = 1
			m["console_origin"] = s.URL
			m["console_spki_sha256"] = tlspin.Of(s.Certificate()).String()
			m["device_id"] = id
			m["preshared_key"] = true
			if allowed != nil {
				m["allowed_ips"] = allowed
			}
		})
	}
	psk := append([]byte(nil), key[:]...)
	out, err := FetchServices(profile(nil), psk)
	if err != nil || !strings.Contains(out, "10.66.67.2") || !strings.Contains(out, `"purpose":"office"`) || !isZero(psk) || requests.Load() != 1 {
		t.Fatalf("bridge fetch failed: %v", err)
	}
	psk = append([]byte(nil), key[:]...)
	_, err = FetchServices(profile([]string{"10.66.66.1/32"}), psk)
	if codeOf(err) != CodeCatalogReply || !isZero(psk) {
		t.Fatal("unrouted service accepted")
	}
	psk = []byte{1}
	_, err = FetchServices(profile(nil), psk)
	if codeOf(err) != CodePSK || !isZero(psk) || requests.Load() != 2 {
		t.Fatal("bad PSK sent a request")
	}
}

func TestCheckDeviceAccess(t *testing.T) {
	const id = "dev_0123456789abcdef"
	const realm = `Bearer realm="lazywolf-device-catalog"`
	const denied = `{"error":"device_unauthorized","message":"device catalog authorization failed"}`
	const empty = `{"format":"lazywolf-services/1","services":[]}`
	const service = `{"format":"lazywolf-services/1","services":[{"id":"svc_0123456789abcdef","name":"SSH","virtual_ip":"10.66.67.2","port":22,"proto":"tcp"}]}`
	for _, tc := range []struct {
		name            string
		status          int
		challenge, body string
		allowed         bool
		code            string
	}{
		{"empty grants", 200, "", empty, true, ""},
		{"active", 200, "", service, true, ""},
		{"explicit refusal", 401, realm, denied, false, CodeDeviceDenied},
		{"gateway refusal", 401, "", denied, false, CodeCatalogAuth},
		{"forbidden", 403, realm, denied, false, CodeCatalogAuth},
		{"throttled", 429, "", "", false, CodeCatalogThrottled},
		{"unavailable", 503, "", "", false, CodeCatalogUnavailable},
		{"malformed", 200, "", "{}", false, CodeCatalogReply},
		{"outside routes", 200, "", strings.Replace(service, "10.66.67.2", "10.66.68.2", 1), false, CodeCatalogReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			psk := newKey(t)
			token, err := devicecatalog.DeriveToken(keys.PresharedKey(psk), serverPub, id)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(token[:])
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != devicecatalog.PublicAPIPrefix+devicecatalog.Path ||
					r.Header.Get(devicecatalog.DeviceHeader) != id || r.Header.Get(devicecatalog.BrowserHeader) != "1" ||
					r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) {
					t.Error("unexpected catalog request")
				}
				if tc.challenge != "" {
					w.Header().Set("WWW-Authenticate", tc.challenge)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			}))
			defer s.Close()
			raw := profileJSON(t, func(m map[string]any) {
				m["catalog_version"] = 1
				m["console_origin"] = s.URL
				m["console_spki_sha256"] = tlspin.Of(s.Certificate()).String()
				m["device_id"] = id
				m["preshared_key"] = true
				m["api_prefix"] = devicecatalog.PublicAPIPrefix
			})
			snapshot, err := FetchServices(raw, psk)
			ok := snapshot != ""
			if calls.Load() != 1 || !isZero(psk) || ok != tc.allowed || (err == nil) != (tc.code == "") || codeOf(err) != tc.code {
				t.Fatalf("check returned %t, %v, calls=%d, wiped=%t", ok, err, calls.Load(), isZero(psk))
			}
		})
	}
}

func TestCheckDeviceAccessRejectsWrongPinAndOldProfile(t *testing.T) {
	psk := newKey(t)
	if snapshot, err := FetchServices(profileJSON(t, nil), psk); snapshot != "" || codeOf(err) != CodeCatalogUnsupported || !isZero(psk) {
		t.Fatal("unsupported profile was not inconclusive or leaked the key")
	}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("credential sent with wrong pin or invalid key")
	}))
	defer s.Close()
	pin := tlspin.Of(s.Certificate())
	pin[0] ^= 1
	raw := profileJSON(t, func(m map[string]any) {
		m["catalog_version"] = 1
		m["console_origin"] = s.URL
		m["console_spki_sha256"] = pin.String()
		m["device_id"] = "dev_0123456789abcdef"
		m["preshared_key"] = true
	})
	psk = newKey(t)
	if snapshot, err := FetchServices(raw, psk); snapshot != "" || codeOf(err) != CodePinMismatch || !isZero(psk) {
		t.Fatal("wrong pin was not inconclusive or leaked the key")
	}
	psk = []byte{1}
	if snapshot, err := FetchServices(raw, psk); snapshot != "" || codeOf(err) != CodePSK || !isZero(psk) {
		t.Fatal("bad key was not inconclusive or leaked the key")
	}
}

func TestConnectionPurposeUsesDedicatedCredentialAndServerDecision(t *testing.T) {
	const id, reqID = "dev_0123456789abcdef", "req_0123456789abcdef"
	psk := newKey(t)
	defer clear(psk)
	token, err := devicecatalog.DerivePurposeToken(keys.PresharedKey(psk), serverPub, id)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		if r.URL.RequestURI() != devicecatalog.PublicAPIPrefix+devicecatalog.PurposePath ||
			r.Header.Get(devicecatalog.DeviceHeader) != id ||
			r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) {
			t.Error("unexpected purpose path or credential")
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		reply := devicecatalog.PurposeState{Purpose: "home", CanOffice: true}
		switch call {
		case 1, 3:
			if r.Method != http.MethodGet {
				t.Error("a refresh must never write")
			}
		case 2, 4:
			change := devicecatalog.PurposeChange{Target: "office"}
			if call == 4 {
				change = devicecatalog.PurposeChange{CancelID: reqID}
				reply.Result = "cancelled"
			}
			var got devicecatalog.PurposeChange
			if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&got) != nil || got != change {
				t.Error("unexpected purpose change")
			}
		case 5:
			reply.Purpose, reply.Result = "office", "approved"
		case 6:
			http.NotFound(w, r)
			return
		default:
			t.Error("unexpected additional request")
		}
		if call == 2 || call == 3 {
			reply.Request = &devicecatalog.PurposeRequest{ID: reqID, Target: "office", ExpiresAt: time.Now().Add(time.Hour)}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
	}))
	defer s.Close()
	raw := profileJSON(t, func(m map[string]any) {
		m["catalog_version"] = 1
		m["console_origin"] = s.URL
		m["console_spki_sha256"] = tlspin.Of(s.Certificate()).String()
		m["device_id"] = id
		m["preshared_key"] = true
		m["api_prefix"] = devicecatalog.PublicAPIPrefix
	})
	for i, tc := range []struct{ target, cancelID, purpose, pending, result, code string }{
		{"", "", "home", "", "", ""},
		{"office", "", "home", reqID, "", ""},
		{"", "", "home", reqID, "", ""},
		{"", reqID, "home", "", "cancelled", ""},
		{"", "", "office", "", "approved", ""},
		{"", "", "", "", "", CodeCatalogUnsupported},
	} {
		key := append([]byte(nil), psk...)
		out, err := ConnectionPurpose(raw, key, tc.target, tc.cancelID)
		if !isZero(key) || codeOf(err) != tc.code || calls.Load() != int32(i+1) {
			t.Fatalf("step %d: key cleanup, error, or call count mismatch: %v", i, err)
		}
		if tc.code != "" {
			if out != "" {
				t.Fatal("returned stale purpose on error")
			}
			continue
		}
		var state devicecatalog.PurposeState
		if json.Unmarshal([]byte(out), &state) != nil || state.Purpose != tc.purpose || !state.CanOffice || state.Result != tc.result ||
			(tc.pending == "") != (state.Request == nil) || state.Request != nil && (state.Request.ID != tc.pending || state.Request.Target != "office") {
			t.Fatalf("step %d: did not preserve the server decision", i)
		}
	}
	key := append([]byte(nil), psk...)
	if _, err := ConnectionPurpose(profileJSON(t, nil), key, "office", ""); codeOf(err) != CodeCatalogUnsupported || !isZero(key) {
		t.Fatal("old profile must fail locally and wipe key")
	}
}

func TestCatalogBridgeUsesAdvertisedPrefixOnFirstRequest(t *testing.T) {
	const id = "dev_0123456789abcdef"
	for _, tc := range []struct {
		name, prefix string
		mountedHTML  bool
	}{
		{"unrelated HTML at root", "/lazywolf", false},
		{"canonical alias", "/lazywolf/api", false},
		{"HTML at mount never retries root", "/lazywolf", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				mounted := r.URL.RequestURI() == devicecatalog.PublicAPIPrefix+devicecatalog.Path
				if !mounted {
					t.Error("unexpected request outside advertised catalog mount")
				} else if r.Header.Get(devicecatalog.DeviceHeader) != id || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
					t.Error("missing device authorization at advertised mount")
				}
				if !mounted || tc.mountedHTML {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte("<html>unrelated page</html>"))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{}})
			}))
			defer s.Close()
			raw := profileJSON(t, func(m map[string]any) {
				m["catalog_version"] = 1
				m["console_origin"] = s.URL
				m["console_spki_sha256"] = tlspin.Of(s.Certificate()).String()
				m["device_id"] = id
				m["preshared_key"] = true
				m["api_prefix"] = tc.prefix
			})
			psk := newKey(t)
			out, err := FetchServices(raw, psk)
			if requests.Load() != 1 || !isZero(psk) {
				t.Fatal("expected exactly one request and a wiped device key")
			}
			if tc.mountedHTML {
				if codeOf(err) != CodeCatalogReply || out != "" {
					t.Fatal("expected rejection of non-JSON catalog")
				}
			} else if err != nil || !strings.Contains(out, `"services":[]`) {
				t.Fatalf("prefixed service catalog failed: %v", err)
			}
		})
	}
}

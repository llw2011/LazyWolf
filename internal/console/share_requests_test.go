package console

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

// Use the actual pinned client and the existing upgrade route. An approval
// and a later stop must both arrive over one open stream without a poll.
func TestShareRequestsRoundTrip(t *testing.T) {
	ts, viewer, d, _ := enhancedCatalogFixture(t)
	defer ts.srv.Close()
	ts.login()
	phone := mustActiveDevice(t, ts.st, "phone")
	phonePSK, err := ts.st.DevicePSK(phone.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer phonePSK.Zero()
	_, agent := createToken(t, ts, "operator", []string{store.ScopeControl})
	psk, err := ts.st.DevicePSK(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	server := ts.st.ServerPublicKey()
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), true)] = true
	h.StartTLS()
	defer h.Close()
	pin := tlspin.Of(h.Certificate())
	// Use the same pinned catalog reader as Android, without a mesh session.
	checkPhone := func(service string) {
		t.Helper()
		reply, _, err := devicecatalog.FetchWithBrowsers(t.Context(), h.URL, devicecatalog.PublicAPIPrefix, pin, phone.ID, server, phonePSK)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Purpose != devicecatalog.PurposeHome || len(reply.Peers)+len(reply.Routes)+len(reply.Published) != 0 {
			t.Fatal("unexpected phone policy")
		}
		if service == "" {
			if len(reply.Services) != 0 {
				t.Fatal("phone sees an unapproved app")
			}
		} else if len(reply.Services) != 1 || reply.Services[0].ID != service || reply.Services[0].Port != 80 {
			t.Fatal("wrong phone application")
		}
	}
	src, err := devicecatalog.NewShareSource(h.URL, devicecatalog.PublicAPIPrefix, d.ID, pin.String(), server, psk)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Clear()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	state, err := devicecatalog.FetchShares(ctx, src)
	if err != nil || !state.CanShare || len(state.Items) != 1 || state.Items[0].Name != "shared web" {
		t.Fatal("missing original state", err)
	}
	updates := make(chan devicecatalog.ShareState, 12)
	done := make(chan error, 1)
	go func() {
		done <- devicecatalog.WatchShares(ctx, src, func(s devicecatalog.ShareState) {
			select {
			case updates <- s:
			case <-ctx.Done():
			}
		})
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		default:
		}
	}()
	expect := func(name, status string) string {
		t.Helper()
		for {
			select {
			case v := <-updates:
				for _, item := range v.Items {
					if item.Name == name && item.Status == status {
						return item.ID
					}
				}
			case e := <-done:
				t.Fatal("stream ended", e)
			case <-ctx.Done():
				t.Fatalf("no %s push for %s", status, name)
			}
		}
	}
	expect("shared web", "active")
	change := devicecatalog.ShareChange{Kind: "web", Name: "books", Port: 80}
	if _, err := devicecatalog.ChangeShares(ctx, src, change); err != nil {
		t.Fatal(err)
	}
	request := expect("books", "pending")
	const queue = "/api/share-requests"
	pending := body[[]store.ShareRequest](t, ts.req("GET", queue, nil))
	if len(pending) != 1 || pending[0].ID != request || pending[0].DeviceID != d.ID || len(ts.srv.buildStatusSync(nil).ShareRequests) != 1 || len(ts.st.Services()) != 1 {
		t.Fatal("request not isolated")
	}
	if _, err := devicecatalog.ChangeShares(ctx, src, change); !errors.Is(err, devicecatalog.ErrShareConflict) {
		t.Fatal("duplicate", err)
	}
	path := queue + "/" + request + "/decision"
	approve := map[string]any{"decision": "approve", "device_ids": []string{viewer.ID, phone.ID}}
	want(t, ts.req("GET", queue, nil, bearer(agent)), 403, "forbidden")
	want(t, ts.req("POST", path, approve, bearer(agent)), 403, "forbidden")
	want(t, ts.req("POST", path, approve, noHeader(CSRFHeader)), 403, "csrf")
	want(t, ts.req("POST", path, approve, noHeader("Cookie")), 401, "unauthenticated")
	want(t, ts.req("POST", path, `{"decision":"approve","device_ids":[]}`), 400, "share_recipients")
	checkPhone("")
	want(t, ts.req("POST", path, approve), 204, "")
	svc := expect("books", "active")
	checkPhone(svc)
	if len(ts.st.Grants()) != 3 || len(ts.srv.buildStatusSync(nil).ShareRequests) != 0 {
		t.Fatal("approval incomplete")
	}
	want(t, ts.req("POST", path, approve), 409, "share_conflict")
	if _, err := devicecatalog.ChangeShares(ctx, src, devicecatalog.ShareChange{StopID: svc}); err != nil {
		t.Fatal(err)
	}
	expect("books", "stopped")
	checkPhone("")
	if len(ts.st.Grants()) != 1 || len(ts.st.Services()) != 1 {
		t.Fatal("stop affected other services")
	}
	cancel()
}

func TestShareRequestsCredentialSeparation(t *testing.T) {
	ts, d, _, read := enhancedCatalogFixture(t)
	defer ts.srv.Close()
	psk, err := ts.st.DevicePSK(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	purpose, _ := devicecatalog.DerivePurposeToken(psk, ts.st.ServerPublicKey(), d.ID)
	defer clear(purpose[:])
	share, _ := devicecatalog.DeriveShareToken(psk, ts.st.ServerPublicKey(), d.ID)
	defer clear(share[:])
	device := func(tok string) func(*http.Request) {
		return func(r *http.Request) {
			r.TLS = &tls.ConnectionState{}
			r.Header.Del("Origin")
			r.Header.Del("Sec-Fetch-Site")
			r.Header.Set(devicecatalog.DeviceHeader, d.ID)
			bearer(tok)(r)
		}
	}
	cmd := `{"kind":"rdp","port":3389,"name":"preview"}`
	want(t, ts.req("POST", devicecatalog.SharePath, cmd, device(read)), 401, "device_unauthorized")
	want(t, ts.req("POST", devicecatalog.SharePath, cmd, device(base64.RawURLEncoding.EncodeToString(purpose[:]))), 401, "device_unauthorized")
	write := base64.RawURLEncoding.EncodeToString(share[:])
	want(t, ts.req("POST", devicecatalog.PurposePath, `{"target":"home"}`, device(write)), 401, "device_unauthorized")
	want(t, ts.req("POST", devicecatalog.SharePath, cmd), 403, "device_only")
	want(t, ts.req("POST", devicecatalog.SharePath, cmd, device(write), func(r *http.Request) { r.Header.Set("Cookie", "foo=bar") }), 403, "device_only")
	want(t, ts.req("POST", devicecatalog.SharePath, `{"kind":"rdp","port":3389,"name":"a","target_host":"127.0.0.1"}`, device(write)), 400, "bad_request")
	if len(ts.st.ShareRequests()) > 0 || strings.Contains(ts.logs.String(), write) {
		t.Fatal("operation not isolated")
	}
}

func TestShareRequestsExternalExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts, _ := externalFixture(t, "relay.example:443", &TLSInfo{SPKISHA256: strings.Repeat("a", 64)}, func() bool { return true })
		ts.st.SetClock(time.Now)
		ts.srv.cfg.Now = time.Now
		d, err := ts.st.AddDeviceForPurpose("laptop", devicecatalog.PurposeOffice)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub := newPub(t)
		defer priv.Zero()
		if err := ts.st.ActivateDevice(d.ID, pub.String()); err != nil {
			t.Fatal(err)
		}
		defer ts.st.BeginAppSession(d.ID)()
		psk, err := ts.st.DevicePSK(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer psk.Zero()
		key, err := devicecatalog.DeriveShareToken(psk, ts.st.ServerPublicKey(), d.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(key[:])
		payload := strings.NewReader(`{"name":"calendar","kind":"web","port":80}`)
		request := httptest.NewRequest("POST", consoleMount+devicecatalog.SharePath, payload)
		request.TLS, request.Host = &tls.ConnectionState{}, ts.srv.cfg.External.Address
		request.Header.Set(devicecatalog.DeviceHeader, d.ID)
		request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(key[:]))
		request.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.srv.DeviceHandler().ServeHTTP(w, request)
		want(t, w, 200, "")
		q := ts.st.ShareRequests()
		if len(q) != 1 {
			t.Fatal("expected one proposal")
		}
		time.Sleep(time.Until(q[0].ExpiresAt) - time.Second)
		wire := openReviewPipe(t, ts, d.ID, key, devicecatalog.ShareWatchHeaderValue)
		op, b, err := readWSText(wire)
		var v devicecatalog.ShareState
		if op != 1 || err != nil || json.Unmarshal(b, &v) != nil || len(v.Items) != 1 || v.Items[0].Status != "pending" {
			t.Fatalf("missing pending on relay stream: %v", err)
		}
		// Expiry is a read-time transition, not a timer-pushed frame.
		time.Sleep(2 * time.Second)
		if len(ts.st.ShareRequests()) != 0 {
			t.Fatal("expired request still live")
		}
		ts.srv.Close()
	})
}

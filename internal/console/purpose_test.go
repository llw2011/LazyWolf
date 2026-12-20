package console

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

func TestPurposeApprovalEndToEnd(t *testing.T) {
	var events []audit.AuditEvent
	ts, d := claimTS(t, withAudit(&events))
	defer ts.srv.Close()
	if d.Purpose != "home" {
		t.Fatal("unsafe default for an old invite form")
	}
	_, agent := createToken(t, ts, "operator", []string{store.ScopeControl})
	want(t, ts.req("PATCH", "/api/devices/"+d.ID, map[string]string{"name": d.Name, "purpose": "office"}), 400, "bad_request")
	want(t, ts.req("POST", "/api/devices", map[string]string{"name": "staff", "purpose": "office"}), 409, "purpose_mode")
	set := ts.st.Settings()
	set.ConnectPath = store.ConnectPathEnhanced
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	share := func(name string, ids []string) store.Service {
		t.Helper()
		app, err := ts.st.AddServiceWithGrants(store.Service{Name: name, TargetHost: "127.0.0.1", Port: 80, TargetPort: 80, Proto: store.TCP}, "", ids)
		if err != nil {
			t.Fatal(err)
		}
		return app
	}
	home := share("home", []string{d.ID})
	work := share("work", nil)
	c := ts.openClaim(d.ID, "link")
	priv, pub := newPub(t)
	defer priv.Zero()
	if ts.clientKeyReq(c.Path, keyForm(pub.String())).Code != 200 {
		t.Fatal("claim failed")
	}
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
	src, err := devicecatalog.NewPurposeSource(h.URL, devicecatalog.PublicAPIPrefix, d.ID, pin.String(), server, psk)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Clear()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	state, err := devicecatalog.FetchPurpose(ctx, src)
	if err != nil || state.Purpose != "home" || !state.CanOffice {
		t.Fatal("cannot read current purpose", err)
	}
	token, _ := devicecatalog.DeriveToken(psk, server, d.ID)
	defer clear(token[:])
	bearerRead := base64.RawURLEncoding.EncodeToString(token[:])
	asReader := func(r *http.Request) {
		r.TLS = &tls.ConnectionState{}
		r.Header.Set(devicecatalog.DeviceHeader, d.ID)
		r.Header.Set("Authorization", "Bearer "+bearerRead)
	}
	want(t, ts.req("POST", devicecatalog.PurposePath, `{"target":"office"}`, asReader), 401, "device_unauthorized")
	want(t, ts.req("GET", devicecatalog.PurposePath, nil), 403, "insecure_transport")
	if r := catalogReq(ts, d.ID, bearerRead); r.Code != 200 || strings.Contains(r.Body.String(), "purpose") {
		t.Fatal("legacy reader received a new field")
	}
	// Use the actual TLS and catalog stream clients. Both the approval and
	// first snapshot must arrive without a reconnect or a client-side poll.
	snapshots := make(chan devicecatalog.Reply, 10)
	stream := devicecatalog.PeerStream{Origin: h.URL, Pin: pin, DeviceID: d.ID, OnCatalog: func(r devicecatalog.Reply) {
		select {
		case snapshots <- r:
		case <-ctx.Done():
		}
	}}
	done := make(chan struct{})
	go func() { defer close(done); stream.Watch(ctx, token, nil) }()
	defer func() { cancel(); <-done }()
	expect := func(purpose, service string) {
		t.Helper()
		for {
			select {
			case r := <-snapshots:
				if r.Purpose == purpose && len(r.Services) == 1 && r.Services[0].ID == service {
					return
				}
				if r.Purpose == purpose || len(r.Services) > 1 {
					t.Fatal("inconsistent purpose and services")
				}
			case <-ctx.Done():
				t.Fatal("missing catalog push for", purpose)
			}
		}
	}
	expect("home", home.ID)
	// A device may withdraw its own request or ask for another review.
	// Neither operation may change the catalog or revive a previous decision.
	state, err = devicecatalog.ChangePurpose(ctx, src, "office", "")
	if err != nil || state.Request == nil {
		t.Fatal("cannot submit", err)
	}
	prev := state.Request.ID
	state, err = devicecatalog.ChangePurpose(ctx, src, "", prev)
	if err != nil || state.Request != nil || state.Result != "cancelled" {
		t.Fatal("cannot withdraw", err)
	}
	state, err = devicecatalog.ChangePurpose(ctx, src, "office", "")
	if err != nil || state.Request == nil {
		t.Fatal("cannot resubmit", err)
	}
	path := "/api/devices/" + d.ID + "/purpose-decision"
	want(t, ts.req("POST", path, map[string]string{"decision": "reject", "request_id": prev}), 409, "purpose_conflict")
	want(t, ts.req("POST", path, map[string]string{"decision": "reject", "request_id": state.Request.ID}), 204, "")
	state, err = devicecatalog.FetchPurpose(ctx, src)
	if err != nil || state.Result != "rejected" || state.Purpose != "home" {
		t.Fatal("rejection changed scope", err)
	}
	state, err = devicecatalog.ChangePurpose(ctx, src, "office", "")
	if err != nil || state.Request == nil || state.Purpose != "home" {
		t.Fatal("request not pending", err)
	}
	views := body[[]deviceView](t, ts.req("GET", "/api/devices", nil))
	if len(views) != 1 || views[0].PurposeRequest.ID != state.Request.ID {
		t.Fatal("request absent in queue")
	}
	decision := map[string]any{"request_id": state.Request.ID, "decision": "approve"}
	want(t, ts.req("POST", path, `{"request_id":"`+state.Request.ID+`","decision":"approve","service_ids":[]}}`), 400, "bad_request")
	want(t, ts.req("POST", path, decision, bearer(agent)), 403, "forbidden")
	want(t, ts.req("POST", path, decision, noHeader(CSRFHeader)), 403, "csrf")
	want(t, ts.req("POST", path, decision, noHeader("Cookie")), 401, "unauthenticated")
	want(t, ts.req("POST", path, decision), 400, "purpose_grants")
	decision["service_ids"] = []string{work.ID}
	want(t, ts.req("POST", path, decision), 400, "purpose_grants")
	decision["service_keys"] = []string{work.ApprovalKey()}
	work.TargetPort = 8080
	if _, err := ts.st.UpdateService(work); err != nil {
		t.Fatal(err)
	}
	want(t, ts.req("POST", path, decision), 400, "purpose_grants")
	if len(ts.st.Grants()) != 1 || ts.st.Grants()[0].ServiceID != home.ID {
		t.Fatal("stale decision changed access")
	}
	apps := body[[]serviceView](t, ts.req("GET", "/api/services", nil))
	if apps[1].ApprovalKey != work.ApprovalKey() {
		t.Fatal("service review mismatch")
	}
	decision["service_keys"] = []string{apps[1].ApprovalKey}
	before := ts.syncCount()
	events = nil
	want(t, ts.req("POST", path, decision), 204, "")
	if ts.syncCount() != before+1 || len(events) != 3 || events[0].Action != audit.ActionPurposeApprove || events[1].Action != audit.ActionGrantRemove || events[2].Action != audit.ActionGrantAdd {
		t.Fatal("expected one commit and complete grant audit")
	}
	expect("office", work.ID)
	want(t, ts.req("POST", path, decision), 409, "purpose_conflict")
	if ts.clientKeyReq(c.Path, keyForm(pub.String())).Code != 404 {
		t.Fatal("one-time invitation reused")
	}
	state, err = devicecatalog.FetchPurpose(ctx, src)
	if err != nil || state.Purpose != "office" || state.Request != nil || state.Result != "approved" {
		t.Fatal("decision not visible to device", err)
	}
	if err := ts.st.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := devicecatalog.FetchPurpose(ctx, src); !errors.Is(err, devicecatalog.ErrAuth) {
		t.Fatal("revoked device retained purpose access")
	}
	purposeToken, _ := devicecatalog.DerivePurposeToken(psk, server, d.ID)
	defer clear(purposeToken[:])
	if strings.Contains(ts.logs.String(), base64.RawURLEncoding.EncodeToString(purposeToken[:])) || strings.Contains(ts.logs.String(), bearerRead) {
		t.Fatal("credential in logs")
	}
}

func TestApproveHomeWithPublicationReview(t *testing.T) {
	ts, viewer, peer, _ := enhancedCatalogFixture(t)
	defer ts.srv.Close()
	ts.login()
	original := ts.st.Services()[0]
	second, err := ts.st.AddServiceWithGrants(store.Service{Name: "desktop", Port: 3389, TargetPort: 3389, Proto: store.TCP}, peer.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	home, err := ts.st.AddServiceWithGrants(store.Service{Name: "album", Port: 80, TargetPort: 8080, TargetHost: "127.0.0.1", Proto: store.TCP}, "", []string{peer.ID})
	if err != nil {
		t.Fatal(err)
	}
	psk, err := ts.st.DevicePSK(peer.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	tok, err := devicecatalog.DerivePurposeToken(psk, ts.st.ServerPublicKey(), peer.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(tok[:])
	state, err := ts.st.ChangeDevicePurpose(peer.ID, tok, devicecatalog.PurposeChange{Target: "home"})
	if err != nil || state.Request == nil {
		t.Fatal(err)
	}
	path := "/api/devices/" + peer.ID + "/purpose-decision"
	decision := map[string]any{"request_id": state.Request.ID, "decision": "approve", "service_ids": []string{home.ID}, "service_keys": []string{home.ApprovalKey()}}
	before := ts.syncCount()
	one := store.PublicationReview{ServiceID: original.ID, Key: original.ApprovalKey(), Recipients: map[string]store.PublicationRecipient{
		viewer.ID: {Name: viewer.Name, Status: store.StatusActive},
	}}
	two := store.PublicationReview{ServiceID: second.ID, Key: second.ApprovalKey(), Recipients: map[string]store.PublicationRecipient{}}
	for _, stale := range [][]store.PublicationReview{nil, {one}, {one, one},
		{one, {ServiceID: home.ID, Key: home.ApprovalKey(), Recipients: two.Recipients}},
		{one, {ServiceID: second.ID, Key: "old", Recipients: two.Recipients}},
		{{ServiceID: original.ID, Key: original.ApprovalKey(), Recipients: two.Recipients}, two},
		{{ServiceID: original.ID, Key: original.ApprovalKey(), Recipients: map[string]store.PublicationRecipient{viewer.ID: {Name: viewer.Name, Status: store.StatusActive, RequestID: "other"}}}, two},
	} {
		decision["stop_sharing"] = stale
		want(t, ts.req("POST", path, decision), 409, "purpose_provider")
	}
	decision["stop_sharing"] = []store.PublicationReview{one, two}
	decision["decision"] = "reject"
	want(t, ts.req("POST", path, decision), 409, "purpose_provider")
	decision["decision"] = "approve"
	decision["service_keys"] = []string{"outdated"}
	want(t, ts.req("POST", path, decision), 400, "purpose_grants")
	if before != ts.syncCount() || len(ts.st.Services()) != 3 || len(ts.st.Grants()) != 2 {
		t.Fatal("invalid decision wrote a partial update")
	}
	decision["service_keys"] = []string{home.ApprovalKey()}
	var events []audit.AuditEvent
	ts.srv.cfg.Audit = func(event audit.AuditEvent) { events = append(events, event) }
	want(t, ts.req("POST", path, decision), 204, "")
	if ts.syncCount() != before+1 || len(ts.st.Services()) != 1 || ts.st.Services()[0].ID != home.ID || len(ts.st.Grants()) != 1 || ts.st.Grants()[0].DeviceID != peer.ID {
		t.Fatal("review must make exactly one change and keep the selected home app")
	}
	if len(events) != 4 || events[0].Action != audit.ActionPurposeApprove || events[1].Action != audit.ActionGrantRemove || events[1].DeviceID != viewer.ID ||
		events[2].Action != audit.ActionServiceDelete || events[3].Action != audit.ActionServiceDelete {
		t.Fatal("outgoing grants and stopped publications must be audited")
	}
	updated, err := ts.st.Device(peer.ID)
	if err != nil || updated.Purpose != "home" || updated.PurposeResult != "approved" {
		t.Fatal("home decision missing")
	}
	want(t, ts.req("POST", path, decision), 409, "purpose_conflict")
}

func TestPurposeOfficeInvitationPaused(t *testing.T) {
	ts, _ := claimTS(t)
	set := ts.st.Settings()
	set.ConnectPath = store.ConnectPathEnhanced
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	d := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "office", "purpose": "office"}))
	if d.Purpose != "office" {
		t.Fatal("missing invitation purpose")
	}
	c := ts.openClaim(d.ID, "link")
	set.ConnectPath = store.ConnectPathDirect
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	priv, pub := newPub(t)
	defer priv.Zero()
	for _, w := range []*httptest.ResponseRecorder{ts.claimReq("GET", c.Path, ""), ts.claimReq("POST", c.Path, "confirm=1"), ts.clientKeyReq(c.Path, keyForm(pub.String()))} {
		if w.Code != 503 || !strings.Contains(w.Body.String(), msgOfficePaused) || !claimOpen(t, ts, c.ID) {
			t.Fatal("paused invitation looked available or was consumed")
		}
	}
	set.ConnectPath = store.ConnectPathEnhanced
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if ts.clientKeyReq(c.Path, keyForm(pub.String())).Code != 200 || claimOpen(t, ts, c.ID) {
		t.Fatal("paused invitation was not restored")
	}
}

package console

import (
	"slices"
	"testing"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

func TestCreateServiceWithRecipientsAdminOnly(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, withAudit(&events))
	ts.login()
	_, agent := createToken(t, ts, "operator", []string{store.ScopeControl})
	a := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "phone"}))
	b := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "laptop"}))
	request := map[string]any{
		"name": "terminal", "proto": "tcp", "port": 22,
		"target_host": "127.0.0.1", "target_port": 22, "device_ids": []string{a.ID, b.ID},
	}
	start := ts.syncCount()
	want(t, ts.req("POST", "/api/services", request, bearer(agent)), 403, "forbidden")
	want(t, ts.req("POST", "/api/services", request, noHeader(CSRFHeader)), 403, "csrf")
	request["device_ids"] = []string{a.ID, "unknown"}
	events = nil
	want(t, ts.req("POST", "/api/services", request), 400, "invalid")
	if len(events) != 1 || events[0].Action != audit.ActionServiceCreate || events[0].Outcome != audit.OutcomeDenied || events[0].ServiceID != "" {
		t.Fatal("invalid request must only audit a denied service creation")
	}
	if start != ts.syncCount() || len(ts.st.Grants())+len(ts.st.Services()) != 0 {
		t.Fatal("rejected publication changed the store")
	}
	events = nil
	request["device_ids"] = []string{a.ID, b.ID}
	w := ts.req("POST", "/api/services", request)
	want(t, w, 201, "")
	sv := body[serviceView](t, w)
	grants := []store.Grant{{DeviceID: a.ID, ServiceID: sv.ID}, {DeviceID: b.ID, ServiceID: sv.ID}}
	if ts.syncCount() != start+1 || !slices.Equal(ts.st.Grants(), grants) {
		t.Fatalf("publication must generate one complete update: %+v", ts.st.Grants())
	}
	if len(events) != 3 || events[0].Action != audit.ActionServiceCreate || events[0].ServiceID != sv.ID {
		t.Fatal("missing service or grant audit events")
	}
	for i, grant := range grants {
		e := events[i+1]
		if e.Action != audit.ActionGrantAdd || e.Outcome != audit.OutcomeSuccess || e.DeviceID != grant.DeviceID || e.ServiceID != sv.ID || e.Actor != audit.ActorConsole {
			t.Fatal("incorrect grant audit event")
		}
	}
	request["device_ids"] = []string{}
	want(t, ts.req("PUT", "/api/services/"+sv.ID, request), 400, "bad_request")
	if !slices.Equal(ts.st.Grants(), grants) {
		t.Fatal("service update changed grants")
	}
	request["name"] = "unassigned"
	want(t, ts.req("POST", "/api/services", request), 201, "")
	if !slices.Equal(ts.st.Grants(), grants) {
		t.Fatal("unassigned service granted access")
	}
}

func TestCreateServiceResolvesProvider(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	if sync := ts.srv.buildStatusSync(nil); sync.ConnectPath != store.ConnectPathDirect {
		t.Fatal("missing initial mode on console sync")
	}
	settings := ts.st.Settings()
	settings.ConnectPath = store.ConnectPathEnhanced
	if err := ts.st.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	provider, err := ts.st.AddDeviceForPurpose("provider", "office")
	if err != nil {
		t.Fatal(err)
	}
	priv, pub := newPub(t)
	defer priv.Zero()
	if err := ts.st.ActivateDevice(provider.ID, pub.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ts.st.BeginAppSession(provider.ID))
	req := map[string]any{
		"name": "ssh", "proto": "tcp", "port": 22, "target_port": 22,
		"provider_device_id": provider.ID, "target_host": "127.0.0.1",
	}
	want(t, ts.req("POST", "/api/services", req), 400, "invalid")
	delete(req, "target_host")
	w := ts.req("POST", "/api/services", req)
	want(t, w, 201, "")
	sv := body[serviceView](t, w)
	if sv.TargetHost != provider.TunnelIP.Addr().String() || sv.ProviderIP != sv.TargetHost || len(ts.st.Grants()) != 0 {
		t.Fatal("provider resolution did not preserve explicit access")
	}
	if sync := ts.srv.buildStatusSync(nil); sync.ConnectPath != store.ConnectPathEnhanced || len(sync.Services) != 1 || sync.Services[0].ID != sv.ID {
		t.Fatal("missing provider service or enhanced mode on console sync")
	}
	if err := ts.st.RevokeDevice(provider.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.st.DeleteDevice(provider.ID); err != nil {
		t.Fatal(err)
	}
	sync := ts.srv.buildStatusSync(nil)
	if len(sync.Services) != 1 || sync.Services[0].ProviderIP != sv.TargetHost {
		t.Fatal("a deleted provider was reclassified as a LAN target")
	}
	if legacy := ts.srv.view(store.Service{TargetHost: "[::ffff:" + sv.TargetHost + "]."}); legacy.ProviderIP != sv.TargetHost {
		t.Fatal("legacy tunnel target did not identify the same provider")
	}
	if local := ts.srv.view(store.Service{TargetHost: "127.0.0.1"}); local.ProviderIP != "" {
		t.Fatal("a local service was mistaken for a device share")
	}
}

package console

import (
	"bytes"
	"slices"
	"testing"

	"lazywolf/internal/store"
)

func TestConsoleRelayRequiresExplicitEnhancement(t *testing.T) {
	ts, d := claimTS(t) // already saved a new endpoint
	put := func(set store.Settings) settingsView {
		t.Helper()
		w := ts.req("PUT", "/api/settings", set)
		want(t, w, 200, "")
		return body[settingsView](t, w)
	}
	restart := func() {
		t.Helper()
		ts.rt.mu.Lock()
		ts.rt.running = ts.st.Settings()
		ts.rt.mu.Unlock()
		if len(ts.srv.settingsView().PendingRestart) != 0 {
			t.Fatal("saved settings are still pending after restart")
		}
	}
	set := ts.st.Settings()
	set.ClaimTTLMinutes++
	v := put(set)
	if v.Saved.RelayMode != "off" || v.Saved.RelayListen != "" || ts.st.HasRelaySecret() || len(v.PendingRestart) != 0 {
		t.Fatal("saving an unrelated setting enabled a relay")
	}
	set.ConnectPath = store.ConnectPathEnhanced
	v = put(set)
	if v.Saved.RelayMode != "embedded" || v.Saved.RelayListen != store.DefaultRelayListen ||
		v.Running.RelayMode != "off" || !slices.Equal(v.PendingRestart, []string{"relay_mode", "relay_listen"}) {
		t.Fatalf("wrong pending relay state: %+v", v)
	}
	want(t, ts.req("POST", "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "link"}), 409, "restart_pending")
	secret, err := ts.st.RelaySecret()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	restart()
	if !slices.Equal(ts.srv.appendRelayEndpoint(nil), []string{"relay://vpn.example.com:9443"}) {
		t.Fatal("enhanced claim does not advertise the configured relay")
	}
	set = v.Saved
	set.ConnectPath = store.ConnectPathDirect
	v = put(set)
	if v.Saved.RelayMode != "off" || v.Saved.RelayListen != "" || len(v.PendingRestart) == 0 {
		t.Fatal("returning to direct did not disable the embedded listener")
	}
	restart()
	if len(ts.srv.appendRelayEndpoint(nil)) != 0 || ts.srv.claimRelayObject() != nil {
		t.Fatal("an inactive relay was advertised after returning to direct")
	}
	set = v.Saved
	set.ConnectPath = store.ConnectPathEnhanced
	put(set)
	got, err := ts.st.RelaySecret()
	defer clear(got)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal("switching paths changed the relay secret")
	}
}

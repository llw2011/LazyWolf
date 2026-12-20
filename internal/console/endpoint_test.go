package console

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestSuggestedConnectEndpoints(t *testing.T) {
	hosts := []string{
		"127.0.0.1:7660",
		"localhost:7660",
		"[::1]:7660",
		"192.168.210.188:7660",
		"home.example.test:8443",
	}
	got := suggestedConnectEndpoints(hosts, 51888)
	if len(got) != 1 || got[0] != "home.example.test:51888" {
		t.Fatalf("public DNS should be the only suggestion: %v", got)
	}

	lanOnly := []string{"127.0.0.1:7660", "192.168.210.188:7660", "10.0.0.5:7660"}
	got = suggestedConnectEndpoints(lanOnly, 51888)
	if len(got) != 2 || got[0] != "192.168.210.188:51888" || got[1] != "10.0.0.5:51888" {
		t.Fatalf("LAN IPs should be suggested when no public DNS: %v", got)
	}

	loop := []string{"127.0.0.1:7660", "localhost:7660"}
	if got = suggestedConnectEndpoints(loop, 51888); len(got) != 0 {
		t.Fatalf("loopback must not be suggested: %v", got)
	}

	two := []string{"127.0.0.1:7660", "one.example.net:8443", "two.example.net:8443"}
	got = suggestedConnectEndpoints(two, 51888)
	if len(got) != 2 || got[0] != "one.example.net:51888" {
		t.Fatalf("multiple public names: %v", got)
	}
}

func TestClaimAutoFillsUniquePublicEndpoint(t *testing.T) {
	ts := newTS(t, true, func(c *Config) {
		c.Hosts = []string{"127.0.0.1:7660", "localhost:7660", "family.example.net:8443"}
	})
	ts.login()
	ts.st.SetClock(ts.clk.now)
	if ts.st.Settings().Endpoint != "" {
		t.Fatal("fixture started with an endpoint")
	}

	w := ts.req(http.MethodGet, "/api/settings", nil)
	want(t, w, http.StatusOK, "")
	view := body[settingsView](t, w)
	if view.SuggestedEndpoint != "family.example.net:51888" || !view.SuggestedUnique || view.Saved.Endpoint != "" {
		t.Fatalf("settings suggestion: %+v", view)
	}

	d := body[deviceView](t, ts.req(http.MethodPost, "/api/devices", map[string]string{"name": "phone-1"})).Device
	c := ts.openClaim(d.ID, "link")
	if c.ID == "" {
		t.Fatal("claim was not created")
	}
	if got := ts.st.Settings().Endpoint; got != "family.example.net:51888" {
		t.Fatalf("endpoint not persisted: %q", got)
	}
	w = ts.req(http.MethodGet, "/api/settings", nil)
	view = body[settingsView](t, w)
	if view.Saved.Endpoint != "family.example.net:51888" || !view.SuggestedUnique {
		t.Fatalf("saved suggestion after claim: %+v", view)
	}
}

func TestClaimDoesNotOverwriteSavedEndpoint(t *testing.T) {
	ts := newTS(t, true, func(c *Config) {
		c.Hosts = []string{"127.0.0.1:7660", "family.example.net:8443"}
	})
	ts.login()
	ts.st.SetClock(ts.clk.now)
	set := ts.st.Settings()
	set.Endpoint = "manual.example.net:51888"
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	d := body[deviceView](t, ts.req(http.MethodPost, "/api/devices", map[string]string{"name": "phone-2"})).Device
	_ = ts.openClaim(d.ID, "link")
	if got := ts.st.Settings().Endpoint; got != "manual.example.net:51888" {
		t.Fatalf("saved endpoint overwritten: %q", got)
	}
}

func TestClaimStillNeedsEndpointWithoutSuggestion(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	ts.st.SetClock(ts.clk.now)
	d := body[deviceView](t, ts.req(http.MethodPost, "/api/devices", map[string]string{"name": "p"})).Device
	w := ts.req(http.MethodPost, "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "link"})
	want(t, w, http.StatusBadRequest, "invalid")
	var payload struct {
		Detail string `json:"detail"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	text := payload.Detail + " " + payload.Error + " " + w.Body.String()
	if !strings.Contains(text, "endpoint") {
		t.Fatalf("expected endpoint required detail, got %s", w.Body.String())
	}
}

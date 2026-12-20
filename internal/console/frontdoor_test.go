package console

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFrontDoorFile(t *testing.T) {
	ts := newTS(t, true)
	path := filepath.Join(ts.st.Dir(), frontDoorFile)
	if err := os.WriteFile(path, []byte("home.example.test:8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ts.srv.loadFrontDoor(); got != "home.example.test:8443" {
		t.Fatalf("loadFrontDoor=%q", got)
	}
	set := ts.st.Settings()
	set.Endpoint = "home.example.test:51888"
	set.RelayMode = "embedded"
	set.RelayListen = "0.0.0.0:9443"
	if err := ts.st.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	got := ts.srv.embeddedRelayDial(ts.st.Settings())
	if got != "home.example.test:8443" {
		t.Fatalf("embeddedRelayDial=%q, want home.example.test:8443", got)
	}
	// Without front-door file, fall back to listen port.
	_ = os.Remove(path)
	got = ts.srv.embeddedRelayDial(ts.st.Settings())
	if got != "home.example.test:9443" {
		t.Fatalf("fallback=%q", got)
	}
}

func TestRememberFrontDoorFillsEndpoint(t *testing.T) {
	ts := newTS(t, true)
	if ts.st.Settings().Endpoint != "" {
		t.Fatalf("endpoint already set: %q", ts.st.Settings().Endpoint)
	}
	ts.srv.rememberFrontDoor("home.example.test:8443")
	if got := ts.srv.loadFrontDoor(); got != "home.example.test:8443" {
		t.Fatalf("front-door file=%q", got)
	}
	if got := ts.st.Settings().Endpoint; got != "home.example.test:51888" {
		t.Fatalf("endpoint=%q", got)
	}
}

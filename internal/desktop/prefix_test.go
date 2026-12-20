package desktop

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

func TestRememberAPIPrefixPersistsDiscoveredMount(t *testing.T) {
	c, p := fixture(t, true)
	if p.APIPrefix != "" {
		t.Fatal("fixture invented a prefix")
	}
	rememberAPIPrefix(c.dataDir, p, devicecatalog.PublicAPIPrefix+"/api")
	if p.APIPrefix != devicecatalog.PublicAPIPrefix {
		t.Fatalf("in-memory prefix %q", p.APIPrefix)
	}
	got, err := client.Load(c.dataDir, p.Name)
	if err != nil || got.APIPrefix != devicecatalog.PublicAPIPrefix {
		t.Fatalf("persisted prefix %q err=%v", got.APIPrefix, err)
	}
	rememberAPIPrefix(c.dataDir, got, devicecatalog.PublicAPIPrefix)
	rememberAPIPrefix(c.dataDir, got, "")
	again, err := client.Load(c.dataDir, p.Name)
	if err != nil || again.APIPrefix != devicecatalog.PublicAPIPrefix {
		t.Fatalf("empty used prefix should not wipe a stored one: %q err=%v", again.APIPrefix, err)
	}
}

func TestConnectDiscoversPublicAPIPrefixForExistingProfile(t *testing.T) {
	c, p := fixture(t, true)
	var root, prefixed int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case devicecatalog.Path:
			root++
			http.Error(w, "404 Not Found", http.StatusNotFound)
		case devicecatalog.PublicAPIPrefix + devicecatalog.Path:
			prefixed++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(servicesReply())
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p.ConsoleOrigin = srv.URL
	p.ConsoleSPKISHA256 = tlspin.Of(srv.Certificate()).String()
	p.APIPrefix = ""
	if err := client.Save(c.dataDir, p); err != nil {
		t.Fatal(err)
	}
	c.fetch = c.fetchAndRememberPrefix
	c.start = func(_ context.Context, runtime *client.Profile, _ *client.Secrets, _ string, opt client.RunOptions) (runningTunnel, error) {
		return fakeStarted(runtime, opt), nil
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if root != 1 || prefixed != 1 {
		t.Fatalf("path probes root=%d prefixed=%d", root, prefixed)
	}
	got, err := client.Load(c.dataDir, p.Name)
	if err != nil || got.APIPrefix != devicecatalog.PublicAPIPrefix {
		t.Fatalf("existing profile did not persist discovered prefix: %q err=%v", got.APIPrefix, err)
	}
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
}

func TestRememberAPIPrefixRejectsUnknownMount(t *testing.T) {
	c, p := fixture(t, true)
	rememberAPIPrefix(c.dataDir, p, "/elsewhere")
	if p.APIPrefix != "" {
		t.Fatalf("unknown prefix stored in memory: %q", p.APIPrefix)
	}
	got, err := client.Load(c.dataDir, p.Name)
	if err != nil || got.APIPrefix != "" {
		t.Fatalf("unknown prefix persisted: %q err=%v", got.APIPrefix, err)
	}
}

func TestWindowKeepsDiscoveredMountEvenWhenSaveFails(t *testing.T) {
	_, p := fixture(t, true)
	original := p.Name
	p.Name = "../invalid"
	rememberAPIPrefix(t.TempDir(), p, devicecatalog.PublicAPIPrefix)
	p.Name = original
	if p.APIPrefix != devicecatalog.PublicAPIPrefix {
		t.Fatal("lost authenticated mount before launching windows")
	}
}

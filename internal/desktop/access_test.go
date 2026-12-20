package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

func TestDesktopAccessForegroundReadsOnlyPinnedCatalog(t *testing.T) {
	c, p := fixture(t, true)
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != devicecatalog.Path {
			t.Error("unexpected probe")
		}
		w.Header().Set("Content-Type", "application/json")
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusForbidden)
		case 2:
			w.Header().Set("WWW-Authenticate", `Bearer realm="lazywolf-device-catalog"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"device_unauthorized"}`))
		case 3:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 4:
			_ = json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{}})
		default:
			t.Error("unexpected extra request")
		}
	}))
	defer srv.Close()
	p.ConsoleOrigin, p.ConsoleSPKISHA256 = srv.URL, tlspin.Of(srv.Certificate()).String()
	if err := client.Save(c.dataDir, p); err != nil {
		t.Fatal(err)
	}
	before, _ := client.Load(c.dataDir, p.Name)
	for i, tc := range []struct {
		want  error
		state string
	}{{ErrCatalog, StateIdle}, {ErrRevoked, StateRevoked}, {ErrCatalog, StateRevoked}, {nil, StateIdle}} {
		if err := c.RecheckAccess(t.Context(), p.Name); !errors.Is(err, tc.want) {
			t.Fatalf("check %d: %v", i, err)
		}
		if s := c.Snapshot(); s.Active != "" || s.Busy || s.State != tc.state || len(s.Services) != 0 || int(calls.Load()) != i+1 {
			t.Fatalf("unexpected state after check %d: %s", i, s.State)
		}
	}
	after, err := client.Load(c.dataDir, p.Name)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("foreground verification changed the saved enrollment")
	}
}

func TestDesktopAccessLateRefusalCannotReplaceAnotherSelection(t *testing.T) {
	c, p := fixture(t, true)
	entered, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("WWW-Authenticate", `Bearer realm="lazywolf-device-catalog"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"device_unauthorized"}`))
	}))
	defer srv.Close()
	p.ConsoleOrigin, p.ConsoleSPKISHA256 = srv.URL, tlspin.Of(srv.Certificate()).String()
	if err := client.Save(c.dataDir, p); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- c.RecheckAccess(t.Context(), p.Name) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("check did not start")
	}
	err := c.Select(p.Name)
	close(release)
	if err != nil || !errors.Is(<-result, context.Canceled) || c.Snapshot().State != StateIdle {
		t.Fatal("stale response changed the new selection")
	}
}

func TestDesktopAccessLiveRevocationClosesOnlyOriginalSession(t *testing.T) {
	c, _ := fixture(t, true)
	c.fetch = func(context.Context, *client.Profile, *client.Secrets) (devicecatalog.Reply, error) {
		return servicesReply(), nil
	}
	var opt client.RunOptions
	var tunnel *fakeTunnel
	c.start = func(_ context.Context, p *client.Profile, _ *client.Secrets, _ string, o client.RunOptions) (runningTunnel, error) {
		opt, tunnel = o, fakeStarted(p, o, servicesReply().Services...)
		return tunnel, nil
	}
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	old := opt.OnDeviceUnauthorized
	if old == nil || len(c.Snapshot().Services) == 0 {
		t.Fatal("catalog watch refusal callback or initial grants missing")
	}
	old()
	old()
	if s := c.Snapshot(); s.State != StateRevoked || len(s.Services) > 0 {
		t.Fatal("old launch rows remained usable during cleanup")
	}
	select {
	case <-tunnel.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("old tunnel was not retired")
	}
	c.opMu.Lock()
	c.opMu.Unlock()
	if s := c.Snapshot(); s.Active != "" || s.Busy || s.State != StateRevoked {
		t.Fatal("refusal disappeared after cleanup")
	}
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	old()
	if s := c.Snapshot(); s.State != StateConnected || len(s.Services) == 0 {
		t.Fatal("old callback stopped a replacement session")
	}
}

func TestDesktopAccessLegacyAndGatewayErrorsAreNotRevocations(t *testing.T) {
	c, p := fixture(t, false)
	if err := c.RecheckAccess(t.Context(), p.Name); !errors.Is(err, devicecatalog.ErrUnsupported) || c.Snapshot().State != StateIdle {
		t.Fatal("manual profiles must not be checked")
	}
	c, _ = fixture(t, true)
	c.fetch = func(context.Context, *client.Profile, *client.Secrets) (devicecatalog.Reply, error) {
		return devicecatalog.Reply{}, devicecatalog.ErrAuth
	}
	if err := c.Connect(t.Context()); !errors.Is(err, ErrCatalog) || c.Snapshot().State == StateRevoked {
		t.Fatal("gateway refusal was mistaken for device revocation")
	}
}

type refreshTunnel struct {
	*fakeTunnel
	receive func(devicecatalog.Reply)
}

func (r *refreshTunnel) CatalogReceiver() func(devicecatalog.Reply) { return r.receive }

func TestDesktopAccessForegroundReconcilesGrantsOnlyForActiveEnrollment(t *testing.T) {
	c, p := fixture(t, true)
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{}})
	}))
	defer srv.Close()
	p.ConsoleOrigin, p.ConsoleSPKISHA256 = srv.URL, tlspin.Of(srv.Certificate()).String()
	if err := client.Save(c.dataDir, p); err != nil {
		t.Fatal(err)
	}
	c.fetch = func(context.Context, *client.Profile, *client.Secrets) (devicecatalog.Reply, error) {
		return servicesReply(), nil
	}
	deliveries := 0
	c.start = func(_ context.Context, p *client.Profile, _ *client.Secrets, _ string, opt client.RunOptions) (runningTunnel, error) {
		return &refreshTunnel{fakeStarted(p, opt, servicesReply().Services...), func(r devicecatalog.Reply) {
			deliveries++
			if len(r.Services) != 0 {
				t.Fatal("wrong catalog received")
			}
			opt.OnStatus(client.LiveStatus{Connected: true, Updated: time.Now()})
		}}, nil
	}
	if err := c.Connect(t.Context()); err != nil || len(c.Snapshot().Services) == 0 {
		t.Fatal("failed to open a test session with granted services")
	}
	if err := c.RecheckAccess(t.Context(), p.Name); err != nil {
		t.Fatal(err)
	}
	if s := c.Snapshot(); s.State != StateConnected || len(s.Services) != 0 || deliveries != 1 {
		t.Fatal("an empty grant list should retire rows but preserve the connection")
	}
	// A different enrollment under the same local name must not affect this
	// running session, even if both use the same console and server key.
	p.DeviceID = "dev_0000000000000002"
	if err := client.Save(c.dataDir, p); err != nil {
		t.Fatal(err)
	}
	if err := c.RecheckAccess(t.Context(), p.Name); !errors.Is(err, context.Canceled) || calls.Load() != 1 || deliveries != 1 {
		t.Fatal("replaced local profile was used for an older session")
	}
}

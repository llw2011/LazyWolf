package desktop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/lock"
	"lazywolf/internal/secret"
)

func testConf(t *testing.T) []byte {
	t.Helper()
	priv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zero()
	server, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Zero()
	pub, err := server.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	b := []byte("[Interface]\nPrivateKey = ")
	b = priv.AppendBase64(b)
	b = append(b, "\nAddress = 10.66.66.3/32\n[Peer]\nPublicKey = "...)
	b = append(b, pub.String()...)
	b = append(b, "\nPresharedKey = "...)
	b = psk.AppendBase64(b)
	b = append(b, "\nEndpoint = 127.0.0.1:51888\nAllowedIPs = 10.66.66.1/32, 10.66.67.0/24\nPersistentKeepalive = 25\n"...)
	t.Cleanup(func() { clear(b) })
	return b
}

func fixture(t *testing.T, catalog bool) (*Controller, *client.Profile) {
	t.Helper()
	if !secret.Supported() {
		t.Skip("DPAPI is Windows-only")
	}
	data := t.TempDir()
	p, err := client.Import(data, "home", testConf(t))
	if err != nil {
		t.Fatal(err)
	}
	if catalog {
		p.CatalogVersion = devicecatalog.Version
		p.ConsoleOrigin = "https://127.0.0.1:17760"
		p.ConsoleSPKISHA256 = strings.Repeat("ab", 32)
		p.DeviceID = "dev_0000000000000001"
	} else {
		p.Forwards = []client.Forward{{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:18080"), Target: netip.MustParseAddrPort("10.66.67.2:80")}}
	}
	if err := client.Save(data, p); err != nil {
		t.Fatal(err)
	}
	c, err := New(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	// Any accidental real start/fetch fails the test before binding a socket.
	c.start = func(context.Context, *client.Profile, *client.Secrets, string, client.RunOptions) (runningTunnel, error) {
		t.Error("unexpected tunnel start")
		return nil, errors.New("test start refused")
	}
	c.fetch = func(context.Context, *client.Profile, *client.Secrets) (devicecatalog.Reply, error) {
		t.Error("unexpected catalog request")
		return devicecatalog.Reply{}, errors.New("test request refused")
	}
	return c, p
}

type fakeTunnel struct {
	status     client.LiveStatus
	closeOnce  sync.Once
	closed     chan struct{}
	closeCount atomic.Int32
}

func (t *fakeTunnel) Snapshot() client.LiveStatus { return t.status }
func (t *fakeTunnel) Close() error {
	t.closeOnce.Do(func() { t.closeCount.Add(1); close(t.closed) })
	return nil
}

func fakeStarted(p *client.Profile, opt client.RunOptions, grants ...devicecatalog.Service) *fakeTunnel {
	t := &fakeTunnel{closed: make(chan struct{}), status: client.LiveStatus{Connected: true, Updated: time.Now()}}
	for i, f := range append(append([]client.Forward{}, p.Forwards...), opt.AutoForwards...) {
		listen := f.Listen
		if listen.Port() == 0 {
			listen = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(20000+i))
		}
		t.status.Forwards = append(t.status.Forwards, client.ForwardStatus{Proto: f.Proto, Listen: listen.String(), Target: f.Target.String()})
	}
	for i, grant := range grants {
		target := netip.AddrPortFrom(netip.MustParseAddr(grant.VirtualIP), uint16(grant.Port)).String()
		listen := ""
		for _, f := range t.status.Forwards {
			if f.Target == target && f.Proto == grant.Proto {
				listen = f.Listen
				break
			}
		}
		if listen == "" {
			listen = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(20000+i)).String()
			t.status.Forwards = append(t.status.Forwards, client.ForwardStatus{Proto: grant.Proto, Listen: listen, Target: target})
		}
		t.status.Launch = append(t.status.Launch, client.LaunchService{
			ID: grant.ID, Name: grant.Name, Kind: client.ServiceKind(grant.Proto, uint16(grant.Port)), Protocol: grant.Proto, LocalAddress: listen,
		})
	}
	return t
}

func servicesReply() devicecatalog.Reply {
	return devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{
		{ID: "svc_0000000000000001", Name: "Studio", VirtualIP: "10.66.67.2", Port: 80, Proto: "tcp"},
		{ID: "svc_0000000000000002", Name: "Desktop", VirtualIP: "10.66.67.3", Port: 3389, Proto: "tcp"},
	}}
}

func TestWindowDoesNotConsumeForwardOrReuseListener(t *testing.T) {
	_, p := fixture(t, true)
	window := servicesReply().Services[0]
	window.Browser = true
	p.Forwards = []client.Forward{{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:54321"), Target: netip.MustParseAddrPort("10.66.67.2:80")}}
	services := []devicecatalog.Service{window}
	for i := 0; i < client.MaxForwards; i++ {
		s := servicesReply().Services[1]
		s.Port += i
		services = append(services, s)
	}
	if fw, err := authorizedForwards(p, services); err != nil || len(fw) != 0 {
		t.Fatal("window affected forwarded services")
	}
	status := client.LiveStatus{Launch: []client.LaunchService{{ID: strings.Repeat("c", 32), Name: "书架", Protocol: "window", Kind: "browser"}}}
	for _, kind := range []string{"browser", "dashboard"} {
		status.Launch[0].Kind, status.Launch[0].LocalAddress = kind, ""
		if rows := serviceList(status); len(rows) != 1 || !rows[0].IsWindow() || rows[0].Kind != kind || rows[0].URL != "" {
			t.Fatal("window was lost or has a local endpoint")
		}
		status.Launch[0].LocalAddress = p.Forwards[0].Listen.String()
		if len(serviceList(status)) != 0 {
			t.Fatal("mixed window/forward row accepted")
		}
	}
}

func TestNewReadsWithoutCreatingDirectory(t *testing.T) {
	data := filepath.Join(t.TempDir(), "absent")
	c, err := New(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := os.Stat(data); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("New wrote a data directory")
	}
	if s := c.Snapshot(); s.State != StateIdle || len(s.Profiles) != 0 || s.Active != "" {
		t.Fatalf("unexpected initial state: %+v", s)
	}
	if err := c.Connect(context.Background()); !errors.Is(err, ErrNoProfile) {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestManagedEnrollmentRetainsUserUpdateSource(t *testing.T) {
	c, p := fixture(t, true)
	c.managed = func(data, name string) bool { return data == c.dataDir && name == p.Name }
	if err := c.Connect(context.Background()); !errors.Is(err, ErrManagedConnect) {
		t.Fatal("GUI started a duplicate tunnel", err)
	}
	src, err := client.DesktopUpdateSource(c.dataDir, p.Name)
	if err != nil {
		t.Fatal("user enrollment unavailable for updates", err)
	}
	src.Clear()
	legacy, manual := fixture(t, false)
	if _, err := client.DesktopUpdateSource(legacy.dataDir, manual.Name); err == nil {
		t.Fatal("plain config became an authenticated source")
	}
}

func TestControllerEndpointBindSelection(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	for _, test := range []struct {
		name      string
		endpoints []string
		want      netip.Addr
	}{
		{name: "single loopback", endpoints: []string{"127.0.0.1:17862"}, want: loopback},
		{name: "all loopback", endpoints: []string{"127.0.0.1:17862", "127.0.0.2:17863"}, want: loopback},
		{name: "loopback then remote", endpoints: []string{"127.0.0.1:17862", "192.0.2.25:51888"}},
		{name: "remote then loopback", endpoints: []string{"192.0.2.25:51888", "127.0.0.1:17862"}},
		{name: "hostname", endpoints: []string{"localhost:17862"}},
		{name: "loopback then hostname", endpoints: []string{"127.0.0.1:17862", "vpn.example:51888"}},
		{name: "remote only", endpoints: []string{"192.0.2.25:51888"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, p := fixture(t, false)
			p.Endpoints = append([]string{}, test.endpoints...)
			if err := client.Save(c.dataDir, p); err != nil {
				t.Fatal(err)
			}
			called := false
			c.start = func(_ context.Context, runtimeProfile *client.Profile, _ *client.Secrets, _ string, options client.RunOptions) (runningTunnel, error) {
				called = true
				if options.BindAddr != test.want {
					t.Errorf("UDP bind = %v; want %v", options.BindAddr, test.want)
				}
				if !reflect.DeepEqual(runtimeProfile.Endpoints, test.endpoints) {
					t.Error("runtime endpoint list was rewritten")
				}
				return fakeStarted(runtimeProfile, options), nil
			}
			if err := c.Connect(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !called {
				t.Fatal("controller did not pass runtime options to tunnel start")
			}
			if err := c.Disconnect(); err != nil {
				t.Fatal(err)
			}
			saved, err := client.Load(c.dataDir, p.Name)
			if err != nil || !reflect.DeepEqual(saved.Endpoints, test.endpoints) {
				t.Fatal("persistent endpoint list changed")
			}
		})
	}
}

func TestControllerCatalogLifecycleAndStaleEvents(t *testing.T) {
	c, p := fixture(t, true)
	dir, _ := client.Dir(c.dataDir, p.Name)
	before, err := os.ReadFile(filepath.Join(dir, client.ProfileFile))
	if err != nil {
		t.Fatal(err)
	}
	var loadedSecrets *client.Secrets
	var observe func(client.LiveStatus)
	var run *fakeTunnel
	fetches := 0
	c.fetch = func(ctx context.Context, got *client.Profile, s *client.Secrets) (devicecatalog.Reply, error) {
		fetches++
		if got.Name != p.Name || !s.HasPSK || s.PrivateKey.IsZero() {
			t.Error("missing profile or sealed keys")
		}
		return servicesReply(), nil
	}
	c.start = func(ctx context.Context, got *client.Profile, s *client.Secrets, gotDir string, opt client.RunOptions) (runningTunnel, error) {
		loadedSecrets, observe = s, opt.OnStatus
		if gotDir != dir || opt.AllowLAN || len(opt.Extra)+len(opt.AutoForwards)+len(opt.HTTPServices) != 0 {
			t.Error("unexpected runtime options")
		}
		check := opt
		if check.OnDeviceUnauthorized == nil {
			t.Error("direct desktop connection lost the refusal callback")
		}
		// Function values compare unequal. Verify the hooks separately from
		// the launch catalog and other immutable options.
		check.OnStatus, check.OnDeviceUnauthorized = nil, nil
		want := check
		want.EnableCatalogServices(servicesReply())
		if !reflect.DeepEqual(check, want) {
			t.Error("direct desktop connection did not enable live grant updates")
		}
		if running, err := client.Running(dir); err != nil || !running {
			t.Error("profile was not locked before start")
		}
		run = fakeStarted(got, opt, servicesReply().Services...)
		// A startup callback must not prematurely publish an incomplete run.
		opt.OnStatus(client.LiveStatus{Connected: true})
		return run, nil
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !loadedSecrets.PrivateKey.IsZero() || !loadedSecrets.PresharedKey.IsZero() {
		t.Fatal("secrets survived startup")
	}
	s := c.Snapshot()
	if s.State != StateConnected || s.Busy || s.Active != p.Name || len(s.Services) != 2 {
		t.Fatalf("bad connected state: %+v", s)
	}
	if s.Services[0].URL != "http://127.0.0.1:20000/" || s.Services[1].Kind != "rdp" || s.Services[1].URL != "" {
		t.Fatal("unsafe or missing service actions")
	}
	s.Profiles[0].Name = "corrupt-copy"
	s.Services[0].URL = "https://invalid.example/"
	if c.Snapshot().Profiles[0].Name != p.Name || c.Snapshot().Services[0].URL != "http://127.0.0.1:20000/" {
		t.Fatal("snapshot aliases controller storage")
	}
	removed := s.Services[1]
	if !c.CanLaunch(removed) {
		t.Fatal("live app not launchable")
	}
	run.status.Launch = run.status.Launch[:1]
	if c.CanLaunch(removed) {
		t.Fatal("withdrawn grant still launchable ahead of the next status event")
	}
	observe(run.status)
	if len(c.Snapshot().Services) != 1 {
		t.Fatal("stale initial bindings were merged back after withdrawal")
	}
	for _, err := range []error{c.Select(p.Name), c.Remove(p.Name), c.SaveManualForwards(p.Name, nil), c.Connect(context.Background())} {
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("active operation was allowed: %v", err)
		}
	}
	newer := run.status
	newer.Updated = newer.Updated.Add(time.Second)
	newer.Connected, newer.NoNetwork = false, true
	observe(newer)
	observe(run.status)
	if s := c.Snapshot(); s.State != StateOffline || len(s.Services) != 0 || s.Message != "" {
		t.Fatal("a stale event or listener was shown while offline")
	}
	newer.Updated = newer.Updated.Add(time.Second)
	newer.NoNetwork, newer.HandshakeRetries = false, 1
	observe(newer)
	if s := c.Snapshot(); s.State != StateReconnecting || len(s.Services) != 0 || s.Message != "" {
		t.Fatal("reconnecting displayed stale applications")
	}
	newer.Updated = newer.Updated.Add(time.Second)
	newer.Connected, newer.HandshakeRetries = true, 0
	observe(newer)
	if s := c.Snapshot(); s.State != StateConnected || len(s.Services) != 1 || s.Services[0].ID == removed.ID {
		t.Fatal("recovery did not restore just the currently granted applications")
	}
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	observe(newer)
	if s := c.Snapshot(); s.State != StateIdle || s.Active != "" || len(s.Services) != 0 || s.Profiles[0].InUse {
		t.Fatalf("stale callback revived a stopped session: %+v", s)
	}
	if run.closeCount.Load() != 1 {
		t.Fatal("tunnel not closed exactly once")
	}
	if held, err := client.Running(dir); err != nil || held {
		t.Fatal("profile lock survived stop")
	}
	after, err := os.ReadFile(filepath.Join(dir, client.ProfileFile))
	if err != nil || string(before) != string(after) {
		t.Fatal("ephemeral runtime changed persistent profile")
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fetches != 2 {
		t.Fatal("reconnect did not fetch current authorization")
	}
}

func TestDisconnectCancelsCatalogFetchAndReleasesLock(t *testing.T) {
	c, p := fixture(t, true)
	entered := make(chan struct{})
	var loadedSecrets *client.Secrets
	c.fetch = func(ctx context.Context, _ *client.Profile, s *client.Secrets) (devicecatalog.Reply, error) {
		loadedSecrets = s
		close(entered)
		<-ctx.Done()
		return devicecatalog.Reply{}, ctx.Err()
	}
	result := make(chan error, 1)
	go func() { result <- c.Connect(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("fetch did not begin")
	}
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if !loadedSecrets.PrivateKey.IsZero() || !loadedSecrets.PresharedKey.IsZero() {
		t.Fatal("canceled fetch retained secrets")
	}
	if s := c.Snapshot(); s.State != StateIdle || s.Busy || s.Active != "" {
		t.Fatalf("canceled connection remained active: %+v", s)
	}
	dir, _ := client.Dir(c.dataDir, p.Name)
	if held, err := client.Running(dir); err != nil || held {
		t.Fatal("lock survived canceled startup")
	}
}

func TestCloseCancelsTunnelStartup(t *testing.T) {
	c, p := fixture(t, false)
	entered := make(chan struct{})
	c.start = func(ctx context.Context, _ *client.Profile, _ *client.Secrets, _ string, _ client.RunOptions) (runningTunnel, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	result := make(chan error, 1)
	go func() { result <- c.Connect(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("start did not begin")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	dir, _ := client.Dir(c.dataDir, p.Name)
	if held, err := client.Running(dir); err != nil || held {
		t.Fatal("lock survived Close")
	}
	if err := c.Select(p.Name); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestContextCancelClosesSession(t *testing.T) {
	c, _ := fixture(t, false)
	var run *fakeTunnel
	c.start = func(_ context.Context, p *client.Profile, _ *client.Secrets, _ string, opt client.RunOptions) (runningTunnel, error) {
		run = fakeStarted(p, opt)
		return run, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-run.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("context cancellation leaked tunnel")
	}
	// Synchronize with the cleanup operation after the fake tunnel closes.
	c.opMu.Lock()
	c.opMu.Unlock()
	if c.Snapshot().State != StateIdle {
		t.Fatal("canceled session did not become idle")
	}
}

func TestExternalClientLockPreventsEditingAndConnecting(t *testing.T) {
	original, p := fixture(t, false)
	dir, _ := client.Dir(original.dataDir, p.Name)
	l, err := lock.Acquire(filepath.Join(dir, client.LockFile))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	c, err := New(original.dataDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.start, c.fetch = original.start, original.fetch
	if !c.Snapshot().Profiles[0].InUse {
		t.Fatal("running CLI profile not surfaced")
	}
	if err := c.Connect(context.Background()); !errors.Is(err, ErrInUse) {
		t.Fatal(err)
	}
	if !c.Snapshot().Profiles[0].InUse {
		t.Fatal("failed GUI connection hid an external running client")
	}
	if err := c.SaveManualForwards(p.Name, nil); !errors.Is(err, ErrInUse) {
		t.Fatal(err)
	}
	if err := c.Remove(p.Name); !errors.Is(err, ErrRemove) {
		t.Fatal(err)
	}
	if held, err := client.Running(dir); err != nil || !held {
		t.Fatal("GUI released another client's lock")
	}
	if _, err := client.Load(c.dataDir, p.Name); err != nil {
		t.Fatal("busy profile was removed")
	}
}

func TestImportNamingAndSafeErrorSurface(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI is Windows-only")
	}
	c, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conf := testConf(t)
	if err := c.Import(conf); err != nil {
		t.Fatal(err)
	}
	if err := c.Import(conf); err != nil {
		t.Fatal(err)
	}
	if s := c.Snapshot(); s.Selected != "home-2" || len(s.Profiles) != 2 {
		t.Fatalf("bad automatic naming: %+v", s)
	}
	if err := c.Import([]byte("PrivateKey=PRIVATE-MARKER")); !errors.Is(err, ErrImport) || strings.Contains(err.Error(), "PRIVATE-MARKER") {
		t.Fatal("unsafe import error")
	}
	if err := c.Claim(context.Background(), "https://127.0.0.1:17760/claim/TOKEN-MARKER"); !errors.Is(err, ErrCode) || strings.Contains(err.Error(), "TOKEN-MARKER") {
		t.Fatal("unpinned input accepted or leaked")
	}
	if strings.Contains(c.Snapshot().Message, "MARKER") {
		t.Fatal("input leaked into UI state")
	}
	if err := c.Remove("home"); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove("home-2"); err != nil {
		t.Fatal(err)
	}
	if s := c.Snapshot(); len(s.Profiles) != 0 || s.Selected != "" {
		t.Fatal("removed profiles remained visible")
	}
}

func TestCloseCancelsInFlightClaim(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI is Windows-only")
	}
	entered := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}))
	// httptest's IPv4 listener binds exactly 127.0.0.1; keep this check so a
	// future test fixture change cannot silently widen the network scope.
	if !strings.HasPrefix(srv.Listener.Addr().String(), "127.0.0.1:") {
		srv.Close()
		t.Fatal("test listener is not loopback")
	}
	srv.StartTLS()
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	code, err := claimuri.Build(srv.URL+"/claim/"+strings.Repeat("A", claimuri.TokenLen), hex.EncodeToString(pin[:]))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	claimed := make(chan error, 1)
	go func() { claimed <- c.Claim(context.Background(), code) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("claim request did not start")
	}
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close waited for the claim network timeout")
	}
	if err := <-claimed; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if names, err := client.List(c.dataDir); err != nil || len(names) != 0 {
		t.Fatal("canceled claim left a profile")
	}
}

func TestLegacyManualForwardRoundTripAndEmptyGuard(t *testing.T) {
	c, p := fixture(t, false)
	got, err := c.ManualForwards(p.Name)
	if err != nil || !reflect.DeepEqual(got, p.Forwards) {
		t.Fatal("manual forward read failed")
	}
	got[0].Listen = netip.MustParseAddrPort("0.0.0.0:18080")
	if err := c.SaveManualForwards(p.Name, got); !errors.Is(err, ErrProfile) {
		t.Fatal("LAN listener accepted")
	}
	unchanged, _ := c.ManualForwards(p.Name)
	if !reflect.DeepEqual(unchanged, p.Forwards) {
		t.Fatal("invalid edit changed profile")
	}
	if err := c.SaveManualForwards(p.Name, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(context.Background()); !errors.Is(err, ErrManualNeeded) {
		t.Fatal(err)
	}
}

func TestCatalogRevocationFailsClosed(t *testing.T) {
	c, _ := fixture(t, true)
	c.fetch = func(context.Context, *client.Profile, *client.Secrets) (devicecatalog.Reply, error) {
		return devicecatalog.Reply{}, devicecatalog.ErrDeviceUnauthorized
	}
	if err := c.Connect(context.Background()); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
	if s := c.Snapshot(); s.Active != "" || s.State != StateRevoked || len(s.Services) != 0 {
		t.Fatal("refused device left services usable")
	}
}

func TestRefreshServicesDropsRevokedManualAndThenDevice(t *testing.T) {
	c, p := fixture(t, true)
	// A previously granted service can still have a user-selected local port.
	p.Forwards = []client.Forward{
		{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:18080"), Target: netip.MustParseAddrPort("10.66.67.2:80")},
		{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:13389"), Target: netip.MustParseAddrPort("10.66.67.3:3389")},
	}
	if err := client.Save(c.dataDir, p); err != nil {
		t.Fatal(err)
	}
	catalog := servicesReply()
	var fetchErr error
	c.fetch = func(context.Context, *client.Profile, *client.Secrets) (devicecatalog.Reply, error) {
		return catalog, fetchErr
	}
	var run *fakeTunnel
	var actual []client.Forward
	starts := 0
	c.start = func(_ context.Context, runtimeProfile *client.Profile, _ *client.Secrets, _ string, opt client.RunOptions) (runningTunnel, error) {
		starts++
		actual = append([]client.Forward{}, runtimeProfile.Forwards...)
		run = fakeStarted(runtimeProfile, opt, catalog.Services...)
		return run, nil
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := run
	catalog.Services = catalog.Services[:1]
	if err := c.RefreshServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	if first.closeCount.Load() != 1 || len(actual) != 1 || actual[0].Target.Port() != 80 || len(c.Snapshot().Services) != 1 {
		t.Fatal("removed service survived explicit authorization refresh")
	}
	saved, err := client.Load(c.dataDir, p.Name)
	if err != nil || len(saved.Forwards) != 2 {
		t.Fatal("runtime filtering changed persistent legacy settings")
	}
	second := run
	fetchErr = devicecatalog.ErrDeviceUnauthorized
	if err := c.RefreshServices(context.Background()); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
	if starts != 2 || second.closeCount.Load() != 1 || c.Snapshot().Active != "" || len(c.Snapshot().Services) != 0 {
		t.Fatal("revoked device was restarted or kept listeners")
	}
}

type blockedCloseTunnel struct {
	*fakeTunnel
	entered chan struct{}
	release chan struct{}
}

func (t *blockedCloseTunnel) Close() error {
	close(t.entered)
	<-t.release
	return t.fakeTunnel.Close()
}

func TestExplicitStopWinsDuringServiceRefresh(t *testing.T) {
	c, _ := fixture(t, false)
	old := &blockedCloseTunnel{entered: make(chan struct{}), release: make(chan struct{})}
	starts := 0
	c.start = func(_ context.Context, p *client.Profile, _ *client.Secrets, _ string, opt client.RunOptions) (runningTunnel, error) {
		starts++
		old.fakeTunnel = fakeStarted(p, opt)
		return old, nil
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- c.RefreshServices(context.Background()) }()
	select {
	case <-old.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("refresh did not begin teardown")
	}
	// At this point the old session is invalidated but listeners are closing.
	// Stop must also cancel the pending replacement, not merely the old run.
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	close(old.release)
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if starts != 1 || c.Snapshot().Active != "" || c.Snapshot().State != StateIdle {
		t.Fatal("refresh revived a connection after explicit stop")
	}
}

func TestEmptyCatalogNeverStartsStaleManualForwards(t *testing.T) {
	c, p := fixture(t, true)
	p.Forwards = []client.Forward{{Proto: "udp", Listen: netip.MustParseAddrPort("127.0.0.1:19000"), Target: netip.MustParseAddrPort("10.66.67.2:9000")}}
	if err := client.Save(c.dataDir, p); err != nil {
		t.Fatal(err)
	}
	c.fetch = func(context.Context, *client.Profile, *client.Secrets) (devicecatalog.Reply, error) {
		return devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{}}, nil
	}
	c.start = func(_ context.Context, runtimeProfile *client.Profile, _ *client.Secrets, _ string, opt client.RunOptions) (runningTunnel, error) {
		if len(runtimeProfile.Forwards) != 0 || len(opt.AutoForwards) != 0 {
			t.Error("empty catalog opened stale listeners")
		}
		return fakeStarted(runtimeProfile, opt), nil
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := c.Snapshot(); s.State != StateConnected || len(s.Services) != 0 || s.Message != "" {
		t.Fatal("an empty authorization should show only the connected empty state")
	}
}

func TestServiceBindingsReuseManualAndRejectUnsafeActions(t *testing.T) {
	p := &client.Profile{Address: netip.MustParsePrefix("10.66.66.3/32"), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.67.0/24")}, Forwards: []client.Forward{
		{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:18080"), Target: netip.MustParseAddrPort("10.66.67.2:80")},
	}}
	grants := servicesReply().Services
	fixed, err := authorizedForwards(p, grants)
	if err != nil || len(fixed) != 1 || fixed[0] != p.Forwards[0] {
		t.Fatal("manual service was duplicated")
	}
	if got := httpServiceTargets(fixed); len(got) != 1 || got[0] != fixed[0].Target {
		t.Fatal("HTTP adapter missing on a fixed listener")
	}
	st := fakeStarted(p, client.RunOptions{}, grants...).status
	if got := serviceList(st); len(got) != 2 || got[0].ID != grants[0].ID || got[0].URL != "http://127.0.0.1:18080/" || got[1].URL != "" {
		t.Fatalf("incorrect safe service actions: %+v", got)
	}
	st.Launch[0].LocalAddress, st.Launch[1].LocalAddress = "0.0.0.0:18080", "127.0.0.1:0"
	st.Forwards[0].Listen, st.Forwards[1].Listen = st.Launch[0].LocalAddress, st.Launch[1].LocalAddress
	if got := serviceList(st); len(got) != 0 {
		t.Fatal("unsafe local actions exposed")
	}
	bad := servicesReply().Services
	bad[0].VirtualIP = "192.0.2.9"
	if _, err := authorizedForwards(p, bad); !errors.Is(err, ErrCatalog) {
		t.Fatal("target outside AllowedIPs accepted")
	}
}

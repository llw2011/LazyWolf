package client

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"lazywolf/internal/console"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/engine"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

func TestAppGrantStreamAndDeviceBridge(t *testing.T) {
	testDeviceBridge(t, false)
}

func TestPurposeApprovalAcrossDeviceBridge(t *testing.T) {
	testDeviceBridge(t, true)
}

// Exercise the real TLS policy stream, engine, device-side bridge and
// launcher. The echo servers and all WireGuard sockets are loopback.
// No real SSH/RDP service, endpoint report or LAN discovery is involved.
func testDeviceBridge(t *testing.T, switchPurpose bool) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	loop := netip.MustParseAddr("127.0.0.1")
	settings := st.Settings()
	settings.ConnectPath = store.ConnectPathEnhanced
	if err := st.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	cfg := engine.DefaultConfig(settings)
	cfg.ListenAddr, cfg.ListenPort = loop, 0
	cfg.DNSUpstream = netip.AddrPortFrom(loop, 9)
	cfg.PrivateKey = st.ServerPrivateKey()
	hub, err := engine.Start(cfg, st)
	cfg.PrivateKey.Zero()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	st.OnChange(func() {
		if err := hub.Sync(); err != nil {
			t.Errorf("sync: %v", err)
		}
	})
	web := httptest.NewUnstartedServer(nil)
	srv, err := console.New(console.Config{Store: st, Hosts: []string{web.Listener.Addr().String()}, TLS: true})
	if err != nil {
		web.Close()
		t.Fatal(err)
	}
	var streams atomic.Int32
	web.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == devicecatalog.PunchPath {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == devicecatalog.StreamPath {
			streams.Add(1)
			defer streams.Add(-1)
		}
		srv.Handler().ServeHTTP(w, r)
	})
	web.StartTLS()
	defer web.Close()
	defer srv.Close()
	port := echoServer(t)
	var webPort uint16
	if switchPurpose {
		site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "shared page")
		}))
		defer site.Close()
		webPort = uint16(site.Listener.Addr().(*net.TCPAddr).Port)
	}
	var accepted atomic.Int32
	root := t.TempDir()
	connect := func(p *Profile, sec *Secrets, catalog devicecatalog.Reply) *Tunnel {
		t.Helper()
		opts := RunOptions{BindAddr: loop, Enhanced: true, DialTimeout: 2 * time.Second,
			bridgeTarget: func(n uint16) (uint16, func() bool) {
				if n == 80 && p.Name == "host" && webPort != 0 {
					return webPort, nil
				}
				if n != 8080 || p.Name != "host" {
					t.Error("unexpected host dial")
					return 0, nil
				}
				accepted.Add(1)
				return port, nil
			}}
		opts.EnableCatalogServices(catalog)
		c, err := StartTunnel(t.Context(), p, sec, "", opts)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	start := func(name string) *Tunnel {
		t.Helper()
		dev, err := st.AddDeviceForPurpose(name, "office")
		if err != nil {
			t.Fatal(err)
		}
		keys := newTestKeys(t)
		if err := st.ActivateDevice(dev.ID, mustPub(t, keys.priv)); err != nil {
			t.Fatal(err)
		}
		psk, err := st.DevicePSK(dev.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer psk.Zero()
		sec := &Secrets{PrivateKey: keys.priv, PresharedKey: psk, HasPSK: true}
		defer sec.Zero()
		p := &Profile{Schema: SchemaVersion, Name: name, Address: dev.TunnelIP, MTU: settings.MTU, ServerPublicKey: st.ServerPublicKey(), PresharedKey: true, PersistentKeepalive: 25,
			AllowedIPs: []netip.Prefix{settings.DeviceCIDR, settings.ServiceCIDR}, Endpoints: []string{netip.AddrPortFrom(loop, hub.ListenPort()).String()},
			CatalogVersion: devicecatalog.Version, ConsoleOrigin: web.URL, ConsoleSPKISHA256: tlspin.Of(web.Certificate()).String(), DeviceID: dev.ID}
		if switchPurpose && name == "viewer" {
			dir, err := Dir(root, name)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := Save(root, p); err != nil {
				t.Fatal(err)
			}
			if err := SaveSecrets(dir, sec); err != nil {
				t.Fatal(err)
			}
		}
		return connect(p, sec, devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{}})
	}
	host := start("host")
	defer host.Close()
	viewer := start("viewer")
	defer viewer.Close()
	hostID, viewerID := host.profile.DeviceID, viewer.profile.DeviceID
	var control *Tunnel
	defer func() {
		// Closing clients first lets server-side session withdrawal finish
		// before the engine and the temporary store are closed.
		viewer.Close()
		host.Close()
		if control != nil {
			control.Close()
		}
		waitFor(t, "closed app streams", func() bool { return streams.Load() == 0 })
	}()
	waitFor(t, "policy subscriptions", func() bool { return st.CanPublish(viewerID) && st.CanPublish(hostID) })
	app, err := st.AddServiceWithGrants(store.Service{Name: "demo", Proto: store.TCP, Port: 18080, TargetPort: 8080}, hostID, []string{viewerID})
	if err != nil {
		t.Fatal(err)
	}
	vip := netip.AddrPortFrom(app.VirtualIP, app.Port)
	sender := net.TCPAddrFromAddrPort(netip.AddrPortFrom(viewer.self, 41001))
	launched := func() []LaunchService { _, entries := viewer.launch.snapshot(nil); return entries }
	ready := func() bool {
		_, granted := host.access.admit(sender, 8080)
		target, _ := viewer.access.resolve(vip)
		return len(launched()) == 1 && granted && target == netip.AddrPortFrom(host.self, 8080)
	}
	waitFor(t, "matching provider and viewer policies", ready)
	if _, ok := host.access.admit(sender, 22); ok {
		t.Fatal("another app allowed")
	}
	if _, ok := host.access.admit(net.TCPAddrFromAddrPort(netip.MustParseAddrPort("10.66.66.99:41001")), 8080); ok {
		t.Fatal("different viewer allowed")
	}
	echo := func(c net.Conn) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := io.WriteString(c, "hello"); err != nil {
			t.Fatal(err)
		}
		var b [5]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "hello" {
			t.Fatalf("missing reply: %v", err)
		}
	}
	open := func(client *Tunnel) net.Conn {
		t.Helper()
		_, entries := client.launch.snapshot(nil)
		if len(entries) != 1 {
			t.Fatalf("expected a single launcher entry, got %d", len(entries))
		}
		c, err := net.DialTimeout("tcp4", entries[0].LocalAddress, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		echo(c)
		return c
	}
	// Use the virtual app address without the launcher's device route, as
	// a phone or an older client would. This traverses the service proxy.
	dial := func(target netip.AddrPort) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		return gonet.DialContextTCP(ctx, viewer.stack, tcpip.FullAddress{
			NIC: clientNIC, Addr: tcpip.AddrFrom4(target.Addr().As4()), Port: target.Port(),
		}, ipv4.ProtocolNumber)
	}
	denied := func(target netip.AddrPort) {
		t.Helper()
		if link, err := dial(target); err == nil {
			defer link.Close()
			_ = link.SetDeadline(time.Now().Add(time.Second))
			_, _ = link.Write([]byte("deny"))
			var b [1]byte
			if n, err := link.Read(b[:]); n != 0 || err == nil || isAppTimeout(err) {
				t.Fatal("unauthorized virtual connection remained usable")
			}
		}
	}
	proxied, err := dial(vip)
	if err != nil {
		t.Fatal(err)
	}
	defer proxied.Close()
	echo(proxied)
	c := open(viewer)
	var home store.Service
	var requestID string
	var unaffected net.Conn
	if switchPurpose {
		home, err = st.AddService(store.Service{Name: "home echo", Proto: store.TCP, Port: 18081, TargetHost: "127.0.0.1", TargetPort: echoServer(t)})
		if err != nil {
			t.Fatal(err)
		}
		control = start("control")
		otherID := control.profile.DeviceID
		waitFor(t, "other subscription", func() bool { return st.CanPublish(otherID) })
		if err := st.AddGrant(otherID, app.ID); err != nil {
			t.Fatal(err)
		}
		otherSender := net.TCPAddrFromAddrPort(netip.AddrPortFrom(control.self, 41002))
		waitFor(t, "other device grant", func() bool {
			_, granted := host.access.admit(otherSender, 8080)
			_, entries := control.launch.snapshot(nil)
			return granted && len(entries) == 1
		})
		unaffected = open(control)
		src, _, err := DesktopPurposeSource(root, "viewer")
		if err != nil {
			t.Fatal(err)
		}
		defer src.Clear()
		state, err := devicecatalog.ChangePurpose(t.Context(), src, devicecatalog.PurposeHome, "")
		if err != nil {
			t.Fatal(err)
		}
		if state.Purpose != devicecatalog.PurposeOffice || state.Request == nil || state.Request.Target != devicecatalog.PurposeHome {
			t.Fatal("purpose must remain office until approval")
		}
		requestID = state.Request.ID
		denied(netip.AddrPortFrom(home.VirtualIP, home.Port))
		echo(c)
		echo(proxied)
		echo(unaffected)
	}
	// The public discovery policy forbids loopback. Supply only a loopback
	// candidate here, leaving the live catalog, ACL and handshake intact.
	waitFor(t, "direct app on both ends", func() bool {
		both := true
		for _, pair := range [][2]*Tunnel{{host, viewer}, {viewer, host}} {
			a, b := pair[0], pair[1]
			a.mesh.mu.Lock()
			state := a.mesh.states[b.profile.DeviceID]
			// A late policy snapshot can remove the test-only candidate.
			if state != nil && len(state.candidates) == 0 {
				state.candidates = []netip.AddrPort{netip.AddrPortFrom(loop, b.LocalPort())}
				a.tryMeshCandidateLocked(a.core.Load(), state, 0)
			}
			both = both && state != nil && state.direct
			a.mesh.mu.Unlock()
		}
		return both
	})
	echo(c)
	// An explicit, unlisted device:port dial must not reach the host OS,
	// even over a live direct route for another app on the same provider.
	denied(netip.AddrPortFrom(host.self, 22))
	if switchPurpose {
		if _, err := st.DecidePurpose(viewerID, requestID, "approve", []string{home.ID}, []string{home.ApprovalKey()}); err != nil {
			t.Fatal(err)
		}
	} else if err := st.RemoveGrant(viewerID, app.ID); err != nil {
		t.Fatal(err)
	}
	newCatalog := func() bool {
		entries := launched()
		if !switchPurpose {
			return len(entries) == 0
		}
		viewer.mesh.mu.Lock()
		defer viewer.mesh.mu.Unlock()
		return len(entries) == 1 && entries[0].Name == home.Name && viewer.mesh.states[hostID] == nil
	}
	waitFor(t, "withdrawal on both ends", func() bool {
		_, ok := host.access.admit(sender, 8080)
		target, _ := viewer.access.resolve(vip)
		return !ok && newCatalog() && target == vip
	})
	mustClose := func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		if _, err := c.Read(b[:]); err == nil || isAppTimeout(err) {
			t.Fatalf("flow remained open: %v", err)
		}
	}
	mustClose(c)
	mustClose(proxied)
	denied(vip)
	if switchPurpose {
		denied(netip.AddrPortFrom(host.self, 8080))
		echo(unaffected)
		open(viewer).Close()

		// Reuse exactly the enrollment saved before the request. A reboot
		// must not restore any office route, launcher or provider rights.
		viewer.Close()
		waitFor(t, "original viewer stream closed", func() bool { return streams.Load() == 2 })
		p, sec, err := desktopCredentials(root, "viewer")
		if err != nil {
			t.Fatal(err)
		}
		defer sec.Zero()
		catalog, err := FetchServices(t.Context(), p, sec)
		if err != nil {
			t.Fatal(err)
		}
		if p.DeviceID != viewerID || catalog.Purpose != devicecatalog.PurposeHome ||
			len(catalog.Services) != 1 || catalog.Services[0].ID != home.ID ||
			len(catalog.Peers)+len(catalog.Routes)+len(catalog.Published) != 0 {
			t.Fatal("original enrollment did not receive only the approved home service")
		}
		viewer = connect(p, sec, catalog)
		waitFor(t, "reconnected home viewer", func() bool { return streams.Load() == 3 && newCatalog() })
		open(viewer).Close()
		denied(vip)
		denied(netip.AddrPortFrom(host.self, 8080))
		echo(unaffected)
		if accepted.Load() != 3 {
			t.Fatalf("unexpected number of provider connections: %d", accepted.Load())
		}

		// The same viewer now has a home enrollment. Use only its VIP, as
		// Android does, while an unrelated direct grant remains in use.
		page, err := st.AddServiceWithGrants(store.Service{Name: "Books", Proto: store.TCP, Port: 80, TargetPort: 80}, hostID, nil)
		if err != nil {
			t.Fatal(err)
		}
		url := netip.AddrPortFrom(page.VirtualIP, page.Port)
		raw := netip.AddrPortFrom(host.self, 80)
		denied(url)
		if err := st.AddGrant(viewerID, page.ID); err != nil {
			t.Fatal(err)
		}
		hubSource := net.TCPAddrFromAddrPort(netip.AddrPortFrom(cfg.ServerIP(), 41003))
		waitFor(t, "home viewer and proxy-only publication", func() bool {
			_, ok := host.access.admit(hubSource, 80)
			return ok && len(launched()) == 2
		})
		if _, ok := host.access.admit(sender, 80); ok || st.CanPublish(viewerID) {
			t.Fatal("home viewer acquired direct or publishing rights")
		}
		denied(raw)
		conn, err := dial(url)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+url.String()+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || resp.Close || string(body) != "shared page" {
			t.Fatal("home viewer did not receive the shared website", err)
		}
		if err := st.RemoveGrant(viewerID, page.ID); err != nil {
			t.Fatal(err)
		}
		mustClose(conn)
		waitFor(t, "home web entry and provider port withdrawn", func() bool {
			_, ok := host.access.admit(hubSource, 80)
			return !ok && newCatalog()
		})
		denied(url)
		echo(unaffected)
		return
	}
	if err := st.AddGrant(viewerID, app.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "restored grant", ready)
	c = open(viewer)
	if accepted.Load() != 3 {
		t.Fatalf("unexpected number of local connections: %d", accepted.Load())
	}
	srv.Close()
	waitFor(t, "disconnected control stream", func() bool { _, ok := host.access.admit(sender, 8080); return !ok })
	mustClose(c)
}
func isAppTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

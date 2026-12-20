package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/auth"
	"lazywolf/internal/console"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/engine"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

// The optional renderer uses a real disposable headless browser. All other
// checks (including the pushed grant and withdrawal) run on every verify.
func TestWindowsHomeBrowser(t *testing.T) {
	for _, mode := range []string{"standalone", "managed"} {
		t.Run(mode, func(t *testing.T) { testWindowsHomeBrowser(t, mode == "managed") })
	}
}

func testWindowsHomeBrowser(t *testing.T, managed bool) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	st, err := store.Open(t.TempDir())
	check(err)
	defer st.Close()
	digest, err := auth.Hash([]byte(rand.Text()), auth.Params{Memory: 64, Time: 1, Threads: 1})
	check(err)
	check(st.SetAdminPasswordHash(digest))
	settings := st.Settings()
	settings.ConnectPath = store.ConnectPathDirect
	purpose := devicecatalog.PurposeHome
	if managed {
		settings.ConnectPath = store.ConnectPathEnhanced
		purpose = devicecatalog.PurposeOffice
	}
	check(st.UpdateSettings(settings))
	dev, err := st.AddDeviceForPurpose("Desktop", purpose)
	check(err)
	key := newTestKeys(t)
	check(st.ActivateDevice(dev.ID, mustPub(t, key.priv)))
	psk, err := st.DevicePSK(dev.ID)
	check(err)
	defer psk.Zero()
	loop := netip.MustParseAddr("127.0.0.1")
	cfg := engine.DefaultConfig(settings)
	cfg.ListenAddr, cfg.ListenPort, cfg.DNSUpstream = loop, 0, netip.AddrPortFrom(loop, 9)
	cfg.PrivateKey = st.ServerPrivateKey()
	hub, err := engine.Start(cfg, st)
	cfg.PrivateKey.Zero()
	check(err)
	defer hub.Close()
	web := httptest.NewUnstartedServer(nil)
	srv, err := console.New(console.Config{Store: st, Runtime: folderLabRuntime{hub}, Hosts: []string{web.Listener.Addr().String()}, TLS: true})
	check(err)
	defer srv.Close()
	var windows sync.WaitGroup
	web.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case devicecatalog.PublicAPIPrefix + devicecatalog.WindowPath:
			windows.Add(1)
			defer windows.Done()
		case devicecatalog.PublicAPIPrefix + devicecatalog.Path, devicecatalog.PublicAPIPrefix + devicecatalog.StreamPath:
			if devicecatalog.BrowserCapability(r.Header) != devicecatalog.DashboardWindows {
				t.Error("desktop did not declare its actual capabilities")
			}
		case devicecatalog.PublicAPIPrefix + devicecatalog.PunchPath:
			w.WriteHeader(204)
			return
		}
		srv.Handler().ServeHTTP(w, r)
	})
	web.StartTLS()
	defer func() { web.Close(); windows.Wait() }()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><style>body{background:red;margin:0}input,button{display:block;box-sizing:border-box;width:200px;height:60px}</style>
		<input/><button>查询</button><script>document.querySelector("button").onclick=()=>{if(document.querySelector("input").value==="海边")document.body.style.background="lime"}</script>`)
	}))
	defer app.Close()
	port := uint16(app.Listener.Addr().(*net.TCPAddr).Port)
	_, err = st.AddServiceWithGrants(store.Service{Name: "Web", Proto: store.TCP, Port: 80, TargetHost: "127.0.0.1", TargetPort: port}, "", []string{dev.ID})
	check(err)
	window, err := st.AddServiceWithGrants(store.Service{Name: "书架", Kind: store.KindDynamicBrowser, Proto: store.TCP, Port: 80, TargetHost: "127.0.0.1", TargetPort: port}, "", nil)
	check(err)
	if !errors.Is(st.AddGrant(dev.ID, window.ID), store.ErrBrowserCapabilityUnknown) {
		t.Fatal("unknown viewer received a window")
	}
	data := t.TempDir()
	p := &Profile{Schema: SchemaVersion, Name: "viewer", Address: dev.TunnelIP, MTU: settings.MTU, ServerPublicKey: st.ServerPublicKey(), PresharedKey: true, PersistentKeepalive: 25,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(hub.ServerIP(), 32), settings.ServiceCIDR}, Endpoints: []string{netip.AddrPortFrom(loop, hub.ListenPort()).String()},
		CatalogVersion: devicecatalog.Version, APIPrefix: devicecatalog.PublicAPIPrefix, ConsoleOrigin: web.URL, ConsoleSPKISHA256: tlspin.Of(web.Certificate()).String(), DeviceID: dev.ID}
	dir, err := Dir(data, p.Name)
	check(err)
	check(os.MkdirAll(dir, 0700))
	check(Save(data, p))
	sec := Secrets{PrivateKey: key.priv, PresharedKey: psk, HasPSK: true}
	defer sec.Zero()
	check(SaveSecrets(dir, &sec))
	var tun *Tunnel
	opt := RunOptions{BindAddr: loop, DisableInboundBridge: true}
	if managed {
		blob, e := SealServiceProfile(data, p.Name, nil)
		check(e)
		defer clear(blob)
		check(Remove(data, p.Name))
		opt.ManagedWindows = func(context.Context, *Tunnel) {}
		tun, err = tryServiceTunnel(ctx, blob, opt)
	} else {
		r, _, e := FetchDesktopCatalog(ctx, p, &sec)
		check(e)
		opt.EnableCatalogServices(r)
		tun, err = StartTunnel(ctx, p, &sec, dir, opt)
	}
	sec.Zero()
	check(err)
	defer tun.Close()
	waitFor(t, "connected", tun.Connected)
	if st.BrowserCapability(dev.ID) != "dashboard" {
		t.Fatal("viewer not recognized")
	}
	before, rows := tun.desktopStats()
	if len(before) != 1 || len(rows) != 1 || rows[0].Kind != "http" {
		t.Fatal("ordinary web launch missing")
	}
	check(st.AddGrant(dev.ID, window.ID))
	waitFor(t, "window grant", func() bool { return len(tun.Snapshot().Launch) == 2 })
	after, both := tun.desktopStats()
	i := slices.IndexFunc(both, func(row LaunchService) bool { return row.Kind == "browser" })
	if i < 0 || both[i].LocalAddress != "" || len(after) != 1 || after[0].Listen != before[0].Listen {
		t.Fatal("window created a listener or displaced Web")
	}
	size := devicecatalog.WindowSize{Width: 640, Height: 480}
	if _, err := tun.OpenWindow(ctx, rows[0].ID, size); !errors.Is(err, devicecatalog.ErrAuth) {
		t.Fatal("ordinary web grant opened a window")
	}
	var viewer WindowStream
	if os.Getenv("LAZYWOLF_BROWSER_FIXTURES") == "1" {
		viewer, err = tun.OpenWindow(ctx, both[i].ID, size)
		check(err)
		defer viewer.Close()
		for step, in := range []devicecatalog.WindowInput{{}, {Kind: "tap", X: 40, Y: 25}, {Kind: "text", Text: "海边"}, {Kind: "tap", X: 40, Y: 85}} {
			if step != 0 {
				buf, e := json.Marshal(in)
				check(e)
				check(viewer.WriteMessage(buf))
			}
			for {
				buf, e := viewer.ReadMessage()
				check(e)
				if len(buf) > 0 && buf[0] == devicecatalog.WindowUpdate {
					continue
				}
				frame, e := png.Decode(bytes.NewReader(buf))
				check(e)
				r, g, _, _ := frame.At(500, 390).RGBA()
				if step == 0 && r <= g || step == 3 && r >= g {
					t.Fatalf("incorrect browser result at step %d", step)
				}
				break
			}
		}
	}
	check(st.RemoveGrant(dev.ID, window.ID))
	waitFor(t, "window withdrawal", func() bool { return slices.Equal(tun.Snapshot().Launch, rows) })
	if viewer != nil {
		if _, e := viewer.ReadMessage(); e == nil || ctx.Err() != nil {
			t.Fatal("revocation did not end window")
		}
	}
	if _, e := tun.OpenWindow(ctx, both[i].ID, size); !errors.Is(e, devicecatalog.ErrAuth) {
		t.Fatal("stale window still opened")
	}

	// Republish the same lab site as a new dashboard. The application list
	// must distinguish the read-only grant on both Windows connection paths.
	windows.Wait()
	check(st.DeleteService(window.ID))
	board, err := st.AddServiceWithGrants(store.Service{Name: "运行统计", Kind: store.KindDashboard, Proto: store.TCP,
		Port: 80, TargetHost: "127.0.0.1", TargetPort: port}, "", []string{dev.ID})
	check(err)
	waitFor(t, "dashboard grant", func() bool { return len(tun.Snapshot().Launch) == 2 })
	forwards, services := tun.desktopStats()
	j := slices.IndexFunc(services, func(row LaunchService) bool { return row.Kind == "dashboard" })
	if j < 0 || services[j].Protocol != "window" || services[j].LocalAddress != "" || services[j].ID == both[i].ID ||
		len(forwards) != 1 || forwards[0].Listen != before[0].Listen {
		t.Fatal("dashboard created a listener or inherited the earlier service")
	}
	if viewer != nil {
		dashboard, e := tun.OpenWindow(ctx, services[j].ID, size)
		check(e)
		defer dashboard.Close()
		data, e := dashboard.ReadMessage()
		check(e)
		image, e := png.DecodeConfig(bytes.NewReader(data))
		check(e)
		if image.Width != size.Width || image.Height != size.Height {
			t.Fatal("wrong dashboard viewport")
		}
		if e := dashboard.WriteMessage([]byte(`{"kind":"tap","x":40,"y":25}`)); !errors.Is(e, devicecatalog.ErrInvalidWindowInput) {
			t.Fatal("dashboard accepted tap")
		}
		check(dashboard.WriteMessage([]byte(`{"kind":"scroll","x":30,"y":20,"delta":30}`)))
		for {
			b, e := dashboard.ReadMessage()
			check(e)
			if len(b) > 0 && b[0] == devicecatalog.WindowUpdate {
				continue
			}
			_, e = png.Decode(bytes.NewReader(b))
			check(e)
			break
		}
	}
	check(st.RemoveGrant(dev.ID, board.ID))
	waitFor(t, "dashboard withdrawal", func() bool { return slices.Equal(tun.Snapshot().Launch, rows) })
	if _, e := tun.OpenWindow(ctx, services[j].ID, size); !errors.Is(e, devicecatalog.ErrAuth) {
		t.Fatal("stale dashboard still opened")
	}
}

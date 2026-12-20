package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/auth"
	"lazywolf/internal/console"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/engine"
	"lazywolf/internal/servicecheck"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

type folderLabRuntime struct{ *engine.Engine }

func (r folderLabRuntime) Status() console.RuntimeStatus {
	return console.RuntimeStatus{ListenPort: r.ListenPort()}
}

// Real controller, sealed service profile and WireGuard stack. The only
// host listeners are on 127.0.0.1, all files live in per-test directories.
func TestManagedFolderEndToEnd(t *testing.T) {
	for _, mode := range []string{store.ConnectPathDirect, store.ConnectPathEnhanced} {
		t.Run(mode, func(t *testing.T) { testManagedFolder(t, mode) })
	}
}
func testManagedFolder(t *testing.T, mode string) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	st, e := store.Open(t.TempDir())
	check(e)
	defer st.Close()
	digest, e := auth.Hash([]byte(rand.Text()), auth.Params{Memory: 64, Time: 1, Threads: 1})
	check(e)
	check(st.SetAdminPasswordHash(digest))
	settings := st.Settings()
	settings.ConnectPath = mode
	check(st.UpdateSettings(settings))
	purpose := "home"
	if mode == store.ConnectPathEnhanced {
		purpose = "office"
	}
	dev, e := st.AddDeviceForPurpose("test", purpose)
	check(e)
	k := newTestKeys(t)
	check(st.ActivateDevice(dev.ID, mustPub(t, k.priv)))
	psk, e := st.DevicePSK(dev.ID)
	check(e)
	defer psk.Zero()
	root := t.TempDir()
	f, e := st.AddFolderApp("synthetic", dev.ID, root)
	check(e)
	// The store reads its clock after the caller. Avoid racing the minimum lifetime.
	expiry := time.Now().Add(2 * store.MinAgentTokenTTL)
	access, agent, e := st.CreateAgentTokenWithPermissions("lab", []string{store.ScopeFilesWrite}, expiry, []string{dev.ID}, []string{f.ID}, []string{f.ID})
	check(e)
	loop := netip.MustParseAddr("127.0.0.1")
	cfg := engine.DefaultConfig(settings)
	cfg.ListenAddr = loop
	cfg.ListenPort = 0
	cfg.DNSUpstream = netip.AddrPortFrom(loop, 9)
	cfg.PrivateKey = st.ServerPrivateKey()
	hub, e := engine.Start(cfg, st)
	cfg.PrivateKey.Zero()
	check(e)
	defer hub.Close()
	web := httptest.NewUnstartedServer(nil)
	if web.Listener.Addr().(*net.TCPAddr).IP.String() != "127.0.0.1" {
		web.Close()
		t.Fatal("wrong bind")
	}
	srv, e := console.New(console.Config{Store: st, Runtime: folderLabRuntime{hub}, Hosts: []string{web.Listener.Addr().String()}, TLS: true})
	check(e)
	defer srv.Close()
	declared := make(chan bool, 8)
	web.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, devicecatalog.StreamPath) {
			select {
			case declared <- r.Header.Get(devicecatalog.ServiceCheckHeader) == "1":
			default:
			}
		}
		if r.URL.Path == devicecatalog.PunchPath {
			w.WriteHeader(204)
			return
		}
		srv.Handler().ServeHTTP(w, r)
	})
	web.StartTLS()
	defer web.Close()
	data := t.TempDir()
	p := &Profile{Schema: SchemaVersion, Name: "lab", Address: dev.TunnelIP, MTU: settings.MTU, ServerPublicKey: st.ServerPublicKey(), PresharedKey: true, PersistentKeepalive: 25,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(hub.ServerIP(), 32), settings.ServiceCIDR}, Endpoints: []string{netip.AddrPortFrom(loop, hub.ListenPort()).String()},
		CatalogVersion: devicecatalog.Version, ConsoleOrigin: web.URL, ConsoleSPKISHA256: tlspin.Of(web.Certificate()).String(), DeviceID: dev.ID}
	dir, e := Dir(data, p.Name)
	check(e)
	check(os.MkdirAll(dir, 0700))
	check(Save(data, p))
	sec := Secrets{PrivateKey: k.priv, PresharedKey: psk, HasPSK: true}
	defer sec.Zero()
	check(SaveSecrets(dir, &sec))
	blob, e := SealServiceProfile(data, p.Name, nil)
	check(e)
	defer clear(blob)
	other, e := st.AddFolderApp("unselected", dev.ID, t.TempDir())
	check(e)
	start := func(disabled bool) *Tunnel {
		t.Helper()
		tun, err := tryServiceTunnel(ctx, blob, RunOptions{BindAddr: loop, DisableInboundBridge: disabled})
		check(err)
		t.Cleanup(func() { tun.Close() })
		waitFor(t, "managed connected", tun.Connected)
		select {
		case supported := <-declared:
			if supported == disabled {
				t.Fatal("incorrect service check capability")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no authenticated catalog stream")
		}
		return tun
	}
	tun := start(false)
	defer func() { tun.Close() }()
	call := func(credential, method, path string, payload string, want int, marker string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, web.URL+"/lazywolf/api"+path, bytes.NewBufferString(payload))
		check(err)
		req.Header.Set("Authorization", "Bearer "+credential)
		if method == "PUT" {
			req.Header.Set("Content-Type", "application/octet-stream")
		}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := web.Client().Do(req)
		check(err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		check(err)
		if resp.StatusCode != want || !bytes.Contains(body, []byte(marker)) || bytes.Contains(body, []byte(root)) || bytes.Contains(body, []byte(credential)) {
			t.Fatalf("%s: unexpected or unredacted response (HTTP %d, want %d)", method, resp.StatusCode, want)
		}
	}
	ask := func(method, path, payload string, want int, marker string) {
		t.Helper()
		call(agent, method, "/folder-apps"+path, payload, want, marker)
	}
	// A cloud assistant only has HTTPS to the controller. The Windows
	// service is read through the managed tunnel with no folder grant.
	scope := []string{store.ScopeServiceStatus}
	pair := dev.ID + "/LazyWolfClient"
	rights, secret, e := st.CreateAgentTokenWithPermissions("status", scope, expiry, nil, nil, nil, pair)
	check(e)
	target := "/service-checks/" + pair
	state, e := servicecheck.Query("LazyWolfClient")
	check(e)
	call(secret, "GET", "/service-checks", "", 200, "LazyWolfClient")
	call(secret, "GET", target, "", 200, `"state":"`+state+`"`)
	call(secret, "GET", target+"?extra=1", "", 400, "invalid_check")
	call(secret, "GET", "/service-checks/"+dev.ID+"/sshd", "", 403, "forbidden")
	call(secret, "POST", target, "{}", 403, "forbidden")
	call(secret, "GET", "/devices", "", 403, "forbidden")
	call(secret, "GET", "/folder-apps", "", 403, "forbidden")
	call(agent, "GET", target, "", 403, "forbidden")
	prefix := "/" + f.ID
	probe := prefix + "/status"
	content := prefix + "/file?path=demo/message.txt"
	ask("GET", "", "", 200, f.ID)
	ask("GET", "/"+other.ID+"/status", "", 403, "forbidden")
	ask("GET", probe, "", 200, "readable")
	ask("POST", prefix+"/mkdir", `{"path":"demo"}`, 204, "")
	ask("PUT", content, "test data", 204, "")
	ask("GET", prefix+"/files?path=demo", "", 200, "message.txt")
	ask("GET", content, "", 200, "test data")
	ask("PUT", content, "replacement", 204, "")
	ask("GET", content, "", 200, "replacement")
	ask("GET", prefix+"/files?path=../", "", 403, "path_denied")
	ask("DELETE", content, "", 204, "")
	ask("DELETE", prefix+"/file?path=demo", "", 204, "")
	check(tun.Close())
	tun = start(true)
	ask("GET", probe, "", 502, "helper_unavailable")
	call(secret, "GET", target, "", 502, "check_unavailable")
	check(tun.Close())
	tun = start(false)
	ask("GET", probe, "", 200, "readable")
	call(secret, "GET", target, "", 200, `"state":"`+state+`"`)
	_, e = st.UpdateAgentTokenPermissions(rights.ID, rights.PermissionVersion(), scope, nil, nil, nil, dev.ID+"/sshd")
	check(e)
	call(secret, "GET", target, "", 403, "forbidden")
	call(secret, "GET", "/service-checks", "", 200, "sshd")
	_, e = st.RevokeAgentToken(rights.ID)
	check(e)
	call(secret, "GET", "/service-checks", "", 401, "")
	_, e = st.UpdateAgentTokenPermissions(access.ID, access.PermissionVersion(), []string{store.ScopeFilesRead}, access.DeviceIDs, access.ServiceIDs, access.FolderIDs)
	check(e)
	ask("GET", probe, "", 200, "readable")
	ask("PUT", prefix+"/file?path=denied.txt", "test data", 403, "forbidden")
	if _, err := os.Stat(filepath.Join(root, "denied.txt")); !os.IsNotExist(err) {
		t.Fatal("read-only agent altered the directory")
	}
	check(os.Remove(root))
	ask("GET", probe, "", 404, "folder_missing")
	_, e = st.RevokeAgentToken(access.ID)
	check(e)
	ask("GET", probe, "", 401, "")
}

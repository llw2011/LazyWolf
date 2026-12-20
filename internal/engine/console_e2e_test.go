package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"lazywolf/internal/auth"
	"lazywolf/internal/clientconf"
	"lazywolf/internal/console"
	"lazywolf/internal/store"
	"lazywolf/internal/wgnet"
)

// The console API drives a real store wired to a running engine the way
// 'lazywolf run' wires them (OnChange -> Sync): a device claimed through
// a one-time link gets a peer and its delivered config connects; revoking a device or
// retargeting a service through the API cuts its live flows. No HTTP
// listener is opened; WireGuard and the echo targets use 127.0.0.1 only.
func TestConsoleAPIDrivesEngine(t *testing.T) {
	const pw = "integration-test-password"
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	h, err := auth.Hash([]byte(pw), auth.Params{Memory: 64, Time: 1, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAdminPasswordHash(h); err != nil {
		t.Fatal(err)
	}

	logs := &logSink{t: t}
	cfg := DefaultConfig(st.Settings())
	cfg.ListenAddr = loopback
	cfg.ListenPort = 0
	cfg.DNSUpstream = netip.AddrPortFrom(loopback, startUDPEcho(t, "dns:"))
	cfg.PrivateKey = st.ServerPrivateKey()
	cfg.Logf = logs.logf
	eng, err := Start(cfg, st)
	cfg.PrivateKey.Zero()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	st.OnChange(func() {
		if err := eng.Sync(); err != nil {
			t.Errorf("sync: %v", err)
		}
	})

	srv, err := console.New(console.Config{Store: st, Hosts: []string{"127.0.0.1:7660"}, Logf: logs.logf})
	if err != nil {
		t.Fatal(err)
	}
	var cookie string
	call := func(method, path string, body any, wantCode int) []byte {
		t.Helper()
		var b []byte
		if body != nil {
			b, _ = json.Marshal(body)
		}
		r := httptest.NewRequest(method, "http://127.0.0.1:7660"+path, bytes.NewReader(b))
		r.RemoteAddr = "127.0.0.1:50000"
		if method != "GET" {
			r.Header.Set(console.CSRFHeader, "1")
			r.Header.Set("Origin", "http://127.0.0.1:7660")
			r.Header.Set("Content-Type", "application/json")
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: console.SessionCookie, Value: cookie})
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != wantCode {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == console.SessionCookie {
				cookie = c.Value
			}
		}
		return w.Body.Bytes()
	}

	echo1, echo2 := startTCPEcho(t), startTCPEcho(t)
	call("POST", "/api/login", map[string]string{"password": pw}, 200)
	var dev store.Device
	_ = json.Unmarshal(call("POST", "/api/devices", map[string]string{"name": "laptop"}, 201), &dev)
	var svc store.Service
	_ = json.Unmarshal(call("POST", "/api/services", map[string]any{"name": "echo", "port": 8080, "proto": "tcp",
		"target_host": "127.0.0.1", "target_port": echo1.port()}, 201), &svc)
	call("PUT", "/api/grants/"+dev.ID+"/"+svc.ID, nil, 204)

	// Claim the device through a one-time link, as a LAN PC would, and
	// bring up a client from nothing but the delivered .conf.
	set := st.Settings()
	set.Endpoint = fmt.Sprintf("127.0.0.1:%d", eng.ListenPort())
	call("PUT", "/api/settings", set, 200)
	var claim struct {
		Path string `json:"path"`
	}
	_ = json.Unmarshal(call("POST", "/api/devices/"+dev.ID+"/claims", map[string]string{"kind": "link"}, 201), &claim)
	if eng.PeerCount() != 0 {
		t.Fatal("pending device has a peer")
	}
	claimReq := func(method string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:7660"+claim.Path, strings.NewReader("confirm=1"))
		r.RemoteAddr = "127.0.0.1:50001"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "null")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w
	}
	if w := claimReq("GET"); w.Code != 200 || eng.PeerCount() != 0 {
		t.Fatalf("claim page: %d, %d peers", w.Code, eng.PeerCount())
	}
	w := claimReq("POST")
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("claim: %d %v", w.Code, w.Header())
	}
	cc, err := clientconf.Parse(w.Body.Bytes())
	clear(w.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Zero()
	if want := []netip.Prefix{netip.MustParsePrefix("10.66.66.1/32"), netip.MustParsePrefix("10.66.67.0/24")}; !slices.Equal(cc.AllowedIPs, want) {
		t.Fatalf("AllowedIPs %v, want %v", cc.AllowedIPs, want)
	}
	if eng.PeerCount() != 1 {
		t.Fatalf("claimed device: %d engine peers, want 1", eng.PeerCount())
	}
	if d, _ := st.Device(dev.ID); d.Status != store.StatusActive {
		t.Fatalf("device %s after claim", d.Status)
	}
	if w := claimReq("POST"); w.Code != 404 {
		t.Fatalf("second claim: %d", w.Code)
	}
	serverPriv := st.ServerPrivateKey()
	secrets := [][]byte{bytes.Clone(cc.PrivateKey[:]), bytes.Clone(cc.PresharedKey[:]), bytes.Clone(serverPriv[:]),
		cc.PrivateKey.AppendBase64(nil), cc.PresharedKey.AppendBase64(nil)}
	serverPriv.Zero()
	t.Cleanup(func() { assertNoSecrets(t, logs.text(), secrets...) })

	ctun, tnet, err := netstack.CreateNetTUN([]netip.Addr{cc.Address.Addr()}, []netip.Addr{cc.DNS}, cc.MTU)
	if err != nil {
		t.Fatal(err)
	}
	client := device.NewDevice(ctun, &wgnet.UDPBind{Addr: loopback}, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	t.Cleanup(client.Close)
	conf := appendInterfaceConfig(nil, &cc.PrivateKey, 0)
	conf = fmt.Appendf(conf, "public_key=%x\npreshared_key=%x\nendpoint=%s\npersistent_keepalive_interval=%d\n",
		cc.PeerPublicKey[:], cc.PresharedKey[:], cc.Endpoint, cc.PersistentKeepalive)
	for _, p := range cc.AllowedIPs {
		conf = fmt.Appendf(conf, "allowed_ip=%s\n", p)
	}
	err = client.IpcSet(string(conf))
	clear(conf)
	if err != nil {
		t.Fatal("client config failed")
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}
	dial := func() (interface {
		Close() error
	}, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := tnet.DialContext(ctx, "tcp", netip.AddrPortFrom(svc.VirtualIP, 8080).String())
		if err != nil {
			return nil, err
		}
		return c, echoOnce(c, "hi")
	}

	c1, err := dial()
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	defer c1.Close()
	s := eng.Status()
	if len(s.Peers) != 1 || s.Peers[0].DeviceID != dev.ID || s.Peers[0].LastHandshake.IsZero() || s.Peers[0].Flows != 1 || s.Flows != 1 || s.Peers[0].TxBytes == 0 {
		t.Fatalf("status %+v", s)
	}
	if str := fmt.Sprintf("%+v", s); strings.Contains(str, "private") || strings.Contains(str, "preshared") {
		t.Fatal("status carries key lines")
	}
	assertNoSecrets(t, fmt.Sprintf("%+v %x", s, s), secrets...)

	// Retarget through the API: the old flow is cut, new ones go to echo2.
	call("PUT", "/api/services/"+svc.ID, map[string]any{"name": "echo", "port": 8080, "proto": "tcp",
		"target_host": "127.0.0.1", "target_port": echo2.port()}, 200)
	waitClosed(t, echo1)
	c2, err := dial()
	if err != nil {
		t.Fatalf("dial after retarget: %v", err)
	}
	defer c2.Close()

	// Revoke through the API: the flow is cut and the peer is gone.
	call("POST", "/api/devices/"+dev.ID+"/revoke", nil, 200)
	waitClosed(t, echo2)
	if eng.PeerCount() != 0 || eng.FlowCount(dev.ID) != 0 {
		t.Fatalf("after revoke: %d peers, %d flows", eng.PeerCount(), eng.FlowCount(dev.ID))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if c, err := tnet.DialContext(ctx, "tcp", netip.AddrPortFrom(svc.VirtualIP, 8080).String()); err == nil {
		c.Close()
		t.Fatal("revoked device still connects")
	}
	// Once for the test's port 0 (!= saved port); setting the endpoint
	// must not repeat it.
	if n := strings.Count(logs.text(), "settings changed"); n != 1 {
		t.Errorf("restart warning logged %d times, want 1 (endpoint/claim settings need no restart):\n%s", n, logs.text())
	}
	if strings.Contains(logs.text(), pw) {
		t.Fatal("password logged")
	}
}

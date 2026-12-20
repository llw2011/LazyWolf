package client

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/engine"
	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

func TestHTTPServiceSelectionRequiresExistingLoopbackTCP(t *testing.T) {
	target := netip.MustParseAddrPort("10.66.67.2:80")
	forward := Forward{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:0"), Target: target}
	if selected, err := checkHTTPServices([]Forward{forward}, []netip.AddrPort{target}); err != nil || !selected[target] {
		t.Fatal("automatic HTTP service rejected")
	}
	if _, err := checkHTTPServices(nil, []netip.AddrPort{target}); err == nil {
		t.Fatal("missing forward accepted")
	}
	forward.Proto = "udp"
	if _, err := checkHTTPServices([]Forward{forward}, []netip.AddrPort{target}); err == nil {
		t.Fatal("UDP accepted as HTTP")
	}
	forward.Proto, forward.Listen = "tcp", netip.MustParseAddrPort("192.0.2.1:18080")
	if _, err := checkHTTPServices([]Forward{forward}, []netip.AddrPort{target}); err == nil {
		t.Fatal("LAN HTTP listener accepted")
	}
}

func TestHTTPForwardURLAndCookieBoundaries(t *testing.T) {
	vip, local := netip.MustParseAddrPort("10.66.67.2:80"), netip.MustParseAddrPort("127.0.0.1:18080")
	for _, tc := range []struct{ raw, want string }{
		{"http://10.66.67.2/a%2Fb?q=1#top", "http://127.0.0.1:18080/a%2Fb?q=1#top"},
		{"http://10.66.67.2:80/", "http://127.0.0.1:18080/"},
		{"//10.66.67.2/next", "//127.0.0.1:18080/next"},
		{"/next", "/next"},
		{"https://10.66.67.2/login", "https://10.66.67.2/login"},
		{"http://10.66.67.2:81/", "http://10.66.67.2:81/"},
		{"http://outside.invalid/login", "http://outside.invalid/login"},
		{"http://user@10.66.67.2/", "http://user@10.66.67.2/"},
		{"javascript:alert(1)", "javascript:alert(1)"},
	} {
		if got := mapHTTPAuthority(tc.raw, vip, local); got != tc.want {
			t.Errorf("map %q = %q; want %q", tc.raw, got, tc.want)
		}
	}
	cookie := "sid=opaque; Domain=.10.66.67.2; Path=/; HttpOnly; SameSite=Lax; Unknown=keep"
	want := "sid=opaque; Domain=127.0.0.1; Path=/; HttpOnly; SameSite=Lax; Unknown=keep"
	if got := mapCookieDomain(cookie, vip.Addr().String(), local.Addr().String()); got != want {
		t.Errorf("cookie mapping = %q", got)
	}
	for _, unchanged := range []string{"sid=x; Domain=other.invalid; Secure", "sid=x; Path=/; HttpOnly", "sid=x; Domain=10.66.67.20"} {
		if got := mapCookieDomain(unchanged, vip.Addr().String(), local.Addr().String()); got != unchanged {
			t.Fatal("unrelated cookie changed")
		}
	}
}

type httpForwardRig struct {
	tunnel  *Tunnel
	backend string
	local   string
	vip     string
	second  string
}

// The complete browser -> client -> WireGuard -> server -> backend path runs
// over 127.0.0.1 only. No production store, resolver, route or process is used.
func newHTTPForwardRig(t *testing.T, compat, adapt bool, handler http.Handler, secondService ...bool) *httpForwardRig {
	t.Helper()
	backend := httptest.NewUnstartedServer(handler)
	if backend.Listener.Addr().(*net.TCPAddr).IP.String() != "127.0.0.1" {
		t.Fatal("test listener is not loopback")
	}
	backend.Start()
	t.Cleanup(backend.Close)
	serverPriv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer serverPriv.Zero()
	serverPub, _ := serverPriv.PublicKey()
	private, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Zero()
	public, _ := private.PublicKey()
	psk, err := keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	vip := netip.MustParseAddrPort("10.66.67.2:80")
	backendAddr := backend.Listener.Addr().(*net.TCPAddr).AddrPort()
	src := &e2eSource{v: store.EngineView{
		Generation: 1, Settings: store.DefaultSettings(), PSKs: map[string]keys.PresharedKey{"d1": psk},
		Devices:  []store.Device{{ID: "d1", Name: "http-forward-test", TunnelIP: netip.MustParsePrefix("10.66.66.2/32"), Status: store.StatusActive, PublicKey: public.String()}},
		Services: []store.Service{{ID: "web", Name: "Web", VirtualIP: vip.Addr(), Port: vip.Port(), Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: backendAddr.Port(), HTTPCompat: compat}},
		Grants:   []store.Grant{{DeviceID: "d1", ServiceID: "web"}},
	}}
	secondVIP := netip.MustParseAddrPort("10.66.67.3:80")
	if len(secondService) > 0 && secondService[0] {
		src.v.Services = append(src.v.Services, store.Service{ID: "web2", Name: "Second Web", VirtualIP: secondVIP.Addr(), Port: secondVIP.Port(), Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: backendAddr.Port(), HTTPCompat: compat})
		src.v.Grants = append(src.v.Grants, store.Grant{DeviceID: "d1", ServiceID: "web2"})
	}
	t.Cleanup(func() {
		for id, psk := range src.v.PSKs {
			psk.Zero()
			delete(src.v.PSKs, id)
		}
	})
	cfg := engine.DefaultConfig(src.v.Settings)
	cfg.ListenAddr, cfg.ListenPort, cfg.PrivateKey = netip.MustParseAddr("127.0.0.1"), 0, serverPriv
	cfg.DNSUpstream = netip.MustParseAddrPort("127.0.0.1:9")
	eng, err := engine.Start(cfg, src)
	cfg.PrivateKey.Zero()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	p := &Profile{
		Schema: SchemaVersion, Name: "http-forward", Address: netip.MustParsePrefix("10.66.66.2/32"), MTU: 1420,
		ServerPublicKey: serverPub, PresharedKey: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.67.0/24")},
		PersistentKeepalive: 25, Endpoints: []string{fmt.Sprintf("127.0.0.1:%d", eng.ListenPort())},
	}
	s := Secrets{PrivateKey: private, PresharedKey: psk, HasPSK: true}
	defer s.Zero()
	opt := RunOptions{
		AutoForwards: []Forward{{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:0"), Target: vip}},
		BindAddr:     netip.MustParseAddr("127.0.0.1"), DialTimeout: 3 * time.Second,
		HalfCloseTimeout: 3 * time.Second,
	}
	if adapt {
		opt.HTTPServices = []netip.AddrPort{vip}
	}
	if len(secondService) > 0 && secondService[0] {
		opt.AutoForwards = append(opt.AutoForwards, Forward{Proto: "tcp", Listen: netip.MustParseAddrPort("127.0.0.1:0"), Target: secondVIP})
		if adapt {
			opt.HTTPServices = append(opt.HTTPServices, secondVIP)
		}
	}
	tunnel, err := StartTunnel(context.Background(), p, &s, "", opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	rig := &httpForwardRig{tunnel: tunnel, backend: backendAddr.String(), local: tunnel.ListenAddrs()[0].String(), vip: vip.String()}
	if len(tunnel.ListenAddrs()) > 1 {
		rig.second = tunnel.ListenAddrs()[1].String()
	}
	return rig
}

func testHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestHTTPForwardWithAndWithoutServerCompatibility(t *testing.T) {
	for _, compat := range []bool{false, true} {
		t.Run(fmt.Sprintf("server_compat_%t", compat), func(t *testing.T) {
			var requests atomic.Int32
			rig := newHTTPForwardRig(t, compat, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch r.URL.Path {
				case "/inspect":
					_ = json.NewEncoder(w).Encode(map[string]string{"host": r.Host, "origin": r.Header.Get("Origin"), "referer": r.Header.Get("Referer"), "forwarded": r.Header.Get("Forwarded"), "xforwarded": r.Header.Get("X-Forwarded-Host")})
				case "/redirect":
					host, _, _ := net.SplitHostPort(r.Host)
					w.Header().Set("Clear-Site-Data", `"cookies"`)
					w.Header().Set("Location", "http://"+r.Host+"/next?q=1#top")
					w.Header().Add("Set-Cookie", "sid=opaque; Domain="+host+"; Path=/; HttpOnly; SameSite=Lax; Unknown=keep")
					w.WriteHeader(http.StatusFound)
				case "/external":
					w.Header().Set("Location", "https://outside.invalid/login")
					w.Header().Set("Set-Cookie", "external=x; Domain=outside.invalid; Secure")
					w.WriteHeader(http.StatusFound)
				default:
					w.WriteHeader(http.StatusNoContent)
				}
			}))
			client := testHTTPClient(t)
			req, _ := http.NewRequest(http.MethodGet, "http://"+rig.local+"/inspect", nil)
			req.Header.Set("Origin", "http://"+rig.local)
			req.Header.Set("Referer", "http://"+rig.local+"/from?q=1")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Forwarded", "for=untrusted")
			req.Header.Set("X-Forwarded-Host", "untrusted.invalid")
			response, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]string
			err = json.NewDecoder(response.Body).Decode(&got)
			response.Body.Close()
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("inspection failed: status=%d err=%v", response.StatusCode, err)
			}
			wantHost := rig.vip
			if compat {
				wantHost = rig.backend
			}
			want := map[string]string{"host": wantHost, "origin": "http://" + wantHost, "referer": "http://" + wantHost + "/from?q=1", "forwarded": "", "xforwarded": ""}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("origin mapping = %#v; want %#v", got, want)
			}
			response, err = client.Get("http://" + rig.local + "/redirect")
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusFound || response.Header.Get("Location") != "http://"+rig.local+"/next?q=1#top" {
				t.Fatalf("redirect did not return to local origin: status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
			}
			if response.Header.Get("Clear-Site-Data") != "" {
				t.Fatal("backend could clear other loopback services' cookies")
			}
			if cookie := response.Header.Get("Set-Cookie"); !strings.HasPrefix(cookie, "lw-") || !strings.HasSuffix(cookie, "=opaque; Domain=127.0.0.1; Path=/; HttpOnly; SameSite=Lax; Unknown=keep") {
				t.Fatalf("cookie mapping changed attributes: %q", cookie)
			}
			response, err = client.Get("http://" + rig.local + "/external")
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.Header.Get("Location") != "https://outside.invalid/login" || !strings.HasPrefix(response.Header.Get("Set-Cookie"), "lw-") || !strings.HasSuffix(response.Header.Get("Set-Cookie"), "=x; Domain=outside.invalid; Secure") {
				t.Fatal("unrelated response origin was rewritten")
			}
			before := requests.Load()
			for _, bad := range []struct {
				host, origin, site string
				status             int
			}{
				{host: "untrusted.invalid", status: http.StatusMisdirectedRequest},
				{origin: "https://untrusted.invalid", status: http.StatusForbidden},
				{site: "cross-site", status: http.StatusForbidden},
			} {
				req, _ := http.NewRequest(http.MethodGet, "http://"+rig.local+"/inspect", nil)
				if bad.host != "" {
					req.Host = bad.host
				}
				if bad.origin != "" {
					req.Header.Set("Origin", bad.origin)
				}
				if bad.site != "" {
					req.Header.Set("Sec-Fetch-Site", bad.site)
				}
				response, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				if response.StatusCode != bad.status {
					t.Fatalf("unsafe request: status=%d want=%d", response.StatusCode, bad.status)
				}
			}
			if requests.Load() != before {
				t.Fatal("unsafe request reached backend")
			}
		})
	}
}

func TestHTTPForwardCookiesStayWithTheirService(t *testing.T) {
	rig := newHTTPForwardRig(t, false, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			host, _, _ := net.SplitHostPort(r.Host)
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: host, Domain: host, Path: "/", HttpOnly: true})
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, r.Header.Get("Cookie"))
	}), true)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := testHTTPClient(t)
	client.Jar = jar
	firstURL, _ := url.Parse("http://" + rig.local)
	jar.SetCookies(firstURL, []*http.Cookie{{Name: "other-app-session", Value: "must-not-leak", Path: "/"}})
	for _, address := range []string{rig.local, rig.second} {
		response, err := client.Get("http://" + address + "/set")
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
	}
	if got := len(jar.Cookies(firstURL)); got != 3 {
		t.Fatalf("browser-style cookie jar has %d cookies; want third-party plus two service cookies", got)
	}
	for i, address := range []string{rig.local, rig.second} {
		response, err := client.Get("http://" + address + "/cookies")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != fmt.Sprintf("sid=10.66.67.%d", i+2) {
			t.Fatalf("service received another origin's cookies: %q %v", body, err)
		}
	}
}

func TestHTTPForwardCookiePrefixAndAmbiguity(t *testing.T) {
	scope := "lw-test-"
	for _, name := range []string{"sid", "__Host-session", "__Secure-session"} {
		scoped := scopedCookieName(scope, name)
		if original, ok := unscopedCookieName(scope, scoped); !ok || original != name {
			t.Fatal("cookie name did not round trip")
		}
		if strings.HasPrefix(name, "__") && !strings.HasPrefix(scoped, strings.Split(name, "-")[0]+"-") {
			t.Fatal("browser security prefix removed")
		}
		if _, ok := unscopedCookieName("lw-other-", scoped); ok {
			t.Fatal("another service's cookie accepted")
		}
	}
	if _, ok := scopedSetCookie(scope, "sid=x; Domain=10.66.67.2; Domain=outside.invalid", "10.66.67.2", "127.0.0.1"); ok {
		t.Fatal("ambiguous cookie domain accepted")
	}
	if _, ok := unscopedCookieName(scope, "sid"); ok {
		t.Fatal("unrelated local cookie accepted")
	}
}

func TestHTTPForwardRemainsOptIn(t *testing.T) {
	rig := newHTTPForwardRig(t, true, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unadapted local Host passed virtual authority check")
	}))
	response, err := testHTTPClient(t).Get("http://" + rig.local + "/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("raw TCP path was silently modified: %d", response.StatusCode)
	}
}

func TestHTTPForwardWebSocketSSEAndClose(t *testing.T) {
	for _, compat := range []bool{false, true} {
		t.Run(fmt.Sprintf("server_compat_%t", compat), func(t *testing.T) {
			wsClosed, sseClosed := make(chan struct{}), make(chan struct{})
			rig := newHTTPForwardRig(t, compat, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/ws":
					conn, buffered, err := w.(http.Hijacker).Hijack()
					if err != nil {
						return
					}
					defer conn.Close()
					defer close(wsClosed)
					_, _ = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
					_ = buffered.Flush()
					frame := make([]byte, 8)
					if _, err := io.ReadFull(buffered, frame); err != nil {
						return
					}
					if !reflect.DeepEqual(frame, []byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2}) {
						return
					}
					_, _ = conn.Write([]byte{0x81, 2, 'o', 'k'})
					_, _ = io.Copy(io.Discard, buffered)
				case "/events":
					defer close(sseClosed)
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: ready\n\n")
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				}
			}))
			ws, err := net.DialTimeout("tcp4", rig.local, 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			_ = ws.SetDeadline(time.Now().Add(8 * time.Second))
			_, _ = fmt.Fprintf(ws, "GET /ws HTTP/1.1\r\nHost: %s\r\nOrigin: http://%s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", rig.local, rig.local)
			reader := bufio.NewReader(ws)
			response, err := http.ReadResponse(reader, nil)
			if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("WebSocket upgrade failed: %v", err)
			}
			_, _ = ws.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
			frame := make([]byte, 4)
			if _, err := io.ReadFull(reader, frame); err != nil || !reflect.DeepEqual(frame, []byte{0x81, 2, 'o', 'k'}) {
				t.Fatalf("WebSocket payload not relayed: %v", err)
			}
			events, err := testHTTPClient(t).Get("http://" + rig.local + "/events")
			if err != nil {
				t.Fatal(err)
			}
			defer events.Body.Close()
			line, err := bufio.NewReader(events.Body).ReadString('\n')
			if err != nil || line != "data: ready\n" {
				t.Fatalf("SSE buffered until completion: %q %v", line, err)
			}
			closed := make(chan struct{})
			go func() { _ = rig.tunnel.Close(); close(closed) }()
			for _, done := range []<-chan struct{}{closed, wsClosed, sseClosed} {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("close leaked HTTP, WebSocket or SSE flow")
				}
			}
		})
	}
}

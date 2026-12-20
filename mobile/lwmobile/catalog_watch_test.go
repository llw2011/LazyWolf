package lwmobile

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/tunnel"
)

type testServiceListener chan string

func (l testServiceListener) OnCatalog(snapshot, code string) {
	if code != "" {
		l <- code
		return
	}
	l <- snapshot
}

func TestVisibleCatalogRecoveryReasons(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{
		{401, CodeCatalogAuth},
		{401, CodeDeviceDenied},
		{429, CodeCatalogThrottled},
		{502, "offline"},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == devicecatalog.StreamPath {
					if tc.want == CodeDeviceDenied {
						w.Header().Set("WWW-Authenticate", `Bearer realm="lazywolf-device-catalog"`)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.status)
						_, _ = io.WriteString(w, `{"error":"device_unauthorized"}`)
						return
					}
					w.WriteHeader(tc.status)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{}})
			}))
			defer server.Close()
			raw := profileJSON(t, func(m map[string]any) {
				m["catalog_version"], m["device_id"], m["preshared_key"] = 1, "dev_fedcba9876543210", true
				m["console_origin"] = server.URL
				m["console_spki_sha256"] = tlspin.Of(server.Certificate()).String()
			})
			feed, err := OpenServiceFeed(raw, newKey(t))
			if err != nil {
				t.Fatal(err)
			}
			defer feed.Close()
			events := make(testServiceListener, 2)
			feed.Start(events)
			select {
			case got := <-events:
				if got != tc.want {
					t.Fatalf("unexpected subscription status for %d", tc.status)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("no subscription status")
			}
		})
	}
}

func TestVisibleCatalogReceivesRevokeAndRestoreWithoutDevicePolicy(t *testing.T) {
	const id = "dev_fedcba9876543210"
	const prefix = devicecatalog.PublicAPIPrefix
	peer := testMeshPeer(t)
	grant := devicecatalog.Service{ID: "svc_0123456789abcdef", Name: "Work", VirtualIP: "10.66.67.2", Port: 3389, Proto: "tcp"}
	var loads, streams atomic.Int32
	closed := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(devicecatalog.DeviceHeader) != id || r.Header.Get("Authorization") == "" || r.Header.Get(devicecatalog.AppPolicyHeader) != "" {
			t.Error("unexpected viewer authorization or app policy")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		reply := devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{grant}, ConnectPath: "enhanced", Peers: []devicecatalog.Peer{peer}}
		if r.URL.Path == prefix+devicecatalog.Path {
			loads.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(reply)
			return
		}
		if r.URL.Path != prefix+devicecatalog.StreamPath || streams.Add(1) != 1 {
			t.Error("unexpected second subscription or wrong mount")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		hash := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(hash[:]))
		for i, services := range [][]devicecatalog.Service{{}, {grant}} {
			reply.Services, reply.Revision = services, uint64(i+1)
			body, _ := json.Marshal(map[string]any{"type": "sync", "revision": reply.Revision, "catalog": reply})
			_, _ = conn.Write(append(binary.BigEndian.AppendUint16([]byte{0x81, 126}, uint16(len(body))), body...))
		}
		if _, err := conn.Read(make([]byte, 1)); err != nil {
			close(closed)
		}
	}))
	defer server.Close()
	raw := profileJSON(t, func(m map[string]any) {
		m["catalog_version"], m["device_id"], m["preshared_key"] = 1, id, true
		m["console_origin"], m["api_prefix"] = server.URL, prefix
		m["console_spki_sha256"] = tlspin.Of(server.Certificate()).String()
	})
	key := newKey(t)
	feed, err := OpenServiceFeed(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	defer feed.Close()
	if !isZero(key) || !strings.Contains(feed.Initial(), grant.ID) || strings.Contains(feed.Initial(), peer.ID) {
		t.Fatal("expected a filtered first snapshot and cleared PSK")
	}
	events := make(testServiceListener, 5)
	feed.Start(events)
	feed.Start(events)
	for _, granted := range []bool{false, true} {
		select {
		case snapshot := <-events:
			if !json.Valid([]byte(snapshot)) || strings.Contains(snapshot, grant.ID) != granted || strings.Contains(snapshot, peer.ID) {
				t.Fatal("unexpected public catalog snapshot")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no catalog update")
		}
	}
	feed.Close()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("closing the list left the socket open")
	}
	if loads.Load() != 1 || streams.Load() != 1 || !isZero(feed.token[:]) {
		t.Fatal("unexpected polling, repeated subscription, or retained token")
	}
}

func TestMeshLabWatchesAnInitiallyEmptyCatalog(t *testing.T) {
	for _, beforeCore := range []bool{true, false} {
		t.Run(fmt.Sprintf("beforeCore=%t", beforeCore), func(t *testing.T) {
			testEnhancedPlanStream(t, beforeCore)
		})
	}
}

func testEnhancedPlanStream(t *testing.T, beforeCore bool) {
	const id = "dev_fedcba9876543210"
	var key keys.PresharedKey
	copy(key[:], newKey(t))
	token, _ := devicecatalog.DeriveToken(key, serverPub, id)
	peer := testMeshPeer(t)
	prefix := ""
	if beforeCore {
		// Legacy profile without API metadata behind the public proxy.
		prefix = devicecatalog.PublicAPIPrefix
	}
	var streams atomic.Int32
	synced, closed := make(chan struct{}), make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(devicecatalog.DeviceHeader) != id || r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) {
			t.Error("catalog received wrong credentials")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		reply := devicecatalog.Reply{
			Format: devicecatalog.Format, Services: []devicecatalog.Service{},
			ConnectPath: "enhanced", DeviceCIDR: "10.66.66.0/24",
		}
		if r.URL.Path == prefix+devicecatalog.Path {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(reply)
			return
		}
		if r.URL.Path != prefix+devicecatalog.StreamPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if streams.Add(1) != 1 {
			t.Error("multiple watchers for one session")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
		hash := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		var buf bytes.Buffer
		fmt.Fprintf(&buf, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(hash[:]))
		for i, port := range []string{"12345", "54321"} {
			p := peer
			p.Endpoints = []string{"192.0.2.9:" + port}
			reply.Peers = []devicecatalog.Peer{p}
			reply.Revision = uint64(i + 1)
			body, _ := json.Marshal(map[string]any{"type": "sync", "revision": reply.Revision, "catalog": reply})
			buf.Write([]byte{0x81, 126})
			buf.Write(binary.BigEndian.AppendUint16(nil, uint16(len(body))))
			buf.Write(body)
		}
		buf.Write([]byte{0x89, 0}) // pong confirms both snapshots reached the worker
		if _, err := conn.Write(buf.Bytes()); err != nil {
			t.Error(err)
			return
		}
		var pong [6]byte
		if _, err := io.ReadFull(conn, pong[:]); err != nil || pong[0] != 0x8a {
			t.Error("missing pong")
			return
		}
		close(synced)
		if _, err := conn.Read(pong[:]); err != nil {
			close(closed)
		}
	}))
	defer server.Close()
	raw := profileJSON(t, func(p map[string]any) {
		p["catalog_version"], p["device_id"], p["preshared_key"] = 1, id, true
		p["console_origin"], p["console_spki_sha256"] = server.URL, tlspin.Of(server.Certificate()).String()
	})
	plan, err := ResolveEnhancedPlan(raw, append([]byte(nil), key[:]...))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := ApplyEnhancedRoutes(raw, "10.66.66.0/24")
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t)
	r.e.d.meshLab = true
	defer r.e.stop()
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	if err := r.e.start(7, updated, newKey(t), key[:]); err != nil {
		t.Fatal(err)
	}
	configure := func() {
		t.Helper()
		if err := r.e.configureEnhancedPlan(plan); err != nil {
			t.Fatal(err)
		}
	}
	if beforeCore {
		configure()
	}
	if err := r.e.networkChanged("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if !beforeCore {
		if streams.Load() != 0 {
			t.Fatal("direct mode opened a stream")
		}
		configure()
	}
	select {
	case <-synced:
	case <-time.After(5 * time.Second):
		t.Fatal("never received updated peer endpoint")
	}
	assertMeshUpserts(t, r.cores[0], 2)
	old := r.e.s
	old.mesh.mu.Lock()
	st := old.mesh.states[peer.ID]
	if st == nil || st.endpoint != netip.MustParseAddrPort("192.0.2.9:54321") {
		t.Error("new port did not replace old candidate")
	}
	old.mesh.mu.Unlock()
	r.e.stop()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("stop left the stream open")
	}
	if old.catalog != nil || old.punchToken != [32]byte{} {
		t.Fatal("session retained its subscription or credential")
	}
	old.applyCatalogPeers([]devicecatalog.Peer{peer})
	assertMeshUpserts(t, r.cores[0], 2)
}

func TestCatalogStreamRequiresEnhancedPlanAndAuthenticatedSession(t *testing.T) {
	r := newRig(t)
	defer r.e.stop()
	if err := r.e.start(7, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"mode":"direct"}`, `{"mode":"enhanced"}`, `{"mode":"enhanced","api_prefix":"/other"}`} {
		if err := r.e.configureEnhancedPlan(raw); codeOf(err) != CodeProfile {
			t.Fatal("accepted a plan without authenticated catalog access")
		}
	}
	if r.e.s.catalog != nil {
		t.Fatal("started catalog worker on a legacy profile")
	}
	// No subscription may be left pending for a later Start.
	r.e.stop()
	if err := r.e.configureEnhancedPlan(`{"mode":"enhanced"}`); codeOf(err) != CodeProfile {
		t.Fatal("stopped session accepted an enhanced plan")
	}
}

type catalogGuard struct{ recordingGuard }

func (g *catalogGuard) LookupPhysicalIPv4(host string) string {
	g.systemCalls.Add(1)
	if host == "catalog.example" {
		return "127.0.0.1"
	}
	return ""
}

func TestCatalogPhysicalDialKeepsPinnedHostname(t *testing.T) {
	const id = "dev_fedcba9876543210"
	var key keys.PresharedKey
	copy(key[:], newKey(t))
	token, _ := devicecatalog.DeriveToken(key, serverPub, id)
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		host, _, _ := net.SplitHostPort(r.Host)
		if host != "catalog.example" || r.TLS.ServerName != host || r.Header.Get(devicecatalog.DeviceHeader) != id {
			t.Error("physical DNS answer replaced the pinned host or device")
		}
		switch r.URL.Path {
		case devicecatalog.PublicAPIPrefix + devicecatalog.StreamPath:
			w.WriteHeader(http.StatusNotFound)
		case devicecatalog.PublicAPIPrefix + devicecatalog.PunchPath:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("wrong API mount")
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	guard := &catalogGuard{}
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	stream := devicecatalog.PeerStream{
		Origin: "https://catalog.example:" + port, APIPrefix: devicecatalog.PublicAPIPrefix,
		DeviceID: id, Pin: tlspin.Of(srv.Certificate()),
		DialContext: guardedCatalogDial(ctx, guard, netip.AddrPort{}),
	}
	stream.Watch(ctx, token, func([]devicecatalog.Peer) { t.Error("legacy stream modified peers") })
	reportPunchEndpoints(ctx, stream, token, []string{"192.0.2.4:12345"})
	if requests.Load() != 2 || guard.calls.Load() != 2 || guard.systemCalls.Load() != 2 {
		t.Fatal("stream or report bypassed protected DNS/TCP")
	}
}

func TestAndroidPunchWithdrawsOnlyConfirmedEmptySnapshot(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Endpoints []string `json:"endpoints"`
		}
		if r.Method != http.MethodPost || r.URL.Path != devicecatalog.PunchPath ||
			json.NewDecoder(r.Body).Decode(&body) != nil || body.Endpoints == nil {
			t.Error("expected an explicit endpoint array, never null or absent")
		}
		switch requests.Add(1) {
		case 1:
			if !slices.Equal(body.Endpoints, []string{"192.0.2.4:45678"}) {
				t.Error("first report did not contain the physical address and bind port")
			}
		case 2:
			if len(body.Endpoints) != 0 {
				t.Error("lost network did not withdraw its old endpoint")
			}
		default:
			t.Error("unexpected extra report")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	stream := devicecatalog.PeerStream{Origin: srv.URL, DeviceID: "dev_fedcba9876543210", Pin: tlspin.Of(srv.Certificate())}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m := &meshController{}
	report := func(port uint16) {
		reportPunchEndpoints(ctx, stream, [32]byte{1}, m.punchEndpoints(port))
	}
	report(45678) // no address source
	m.physical = tunnel.NewPushNet(nil)
	report(45678) // waiting for the first callback
	m.physical.Set([]netip.Addr{netip.MustParseAddr("192.0.2.4")})
	report(0) // bind not ready
	if requests.Load() != 0 {
		t.Fatal("uninitialized state cleared the remote catalog")
	}
	report(45678)
	m.physical.Set(nil) // explicit loss of the last physical address
	report(0)
	if requests.Load() != 1 {
		t.Fatal("invalid port triggered a withdrawal")
	}
	report(45678)
	if requests.Load() != 2 {
		t.Fatal("empty snapshot was not sent to the catalog")
	}
}

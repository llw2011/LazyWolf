package lwmobile

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/tunnel"
)

func TestAndroidViewerUsesVIPsWithoutPeerGrants(t *testing.T) {
	peer := testMeshPeer(t)
	service := devicecatalog.Service{ID: "svc_0123456789abcdef", Name: "Web", VirtualIP: "10.66.67.2", Port: 80, Proto: "tcp"}
	reply := devicecatalog.Reply{
		Format: devicecatalog.Format, ConnectPath: "enhanced",
		Services: []devicecatalog.Service{service}, DeviceCIDR: "10.66.66.0/24",
		Peers: []devicecatalog.Peer{peer},
	}
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != devicecatalog.Path || r.Header.Get(devicecatalog.AppPolicyHeader) != "" {
			t.Error("viewer requested device policy, subscription or punch report")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		out := reply
		if requests.Add(1)%2 == 0 {
			// Even a response with unsolicited route metadata must not
			// expose raw devices to Android.
			out.Published = []uint16{3389}
			out.Routes = []devicecatalog.AppRoute{{ServiceID: service.ID, PeerID: peer.ID, Port: 80, Generation: 1}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer server.Close()
	for _, path := range []string{"direct", "relay-tls"} {
		t.Run(path, func(t *testing.T) {
			r := newRig(t)
			defer r.e.stop()
			r.answer("vpn.example.com:51820", "203.0.113.5:51820")
			r.answer("relay.example.com:9443", "203.0.113.5:9443")
			pin := tlspin.Of(server.Certificate()).String()
			raw := profileJSON(t, func(p map[string]any) {
				p["catalog_version"], p["device_id"], p["preshared_key"] = 1, "dev_fedcba9876543210", true
				p["console_origin"], p["console_spki_sha256"] = server.URL, pin
				p["path"], p["relay_url"], p["relay_spki_sha256"] = path, "relay.example.com:9443", pin
				p["allowed_ips"] = []string{"10.66.66.0/24", "10.66.67.0/25", "10.66.66.9/32"}
			})
			plan, err := ResolveEnhancedPlan(raw, newKey(t))
			var resolved EnhancedPlan
			if err != nil || json.Unmarshal([]byte(plan), &resolved) != nil ||
				resolved.Mode != "enhanced" || resolved.PathForce != path || resolved.DeviceCIDR != "" || len(resolved.Peers) != 0 {
				t.Fatalf("unexpected transport or raw device plan: %v", err)
			}
			services, err := FetchServices(raw, newKey(t))
			var visible devicecatalog.Reply
			if err != nil || json.Unmarshal([]byte(services), &visible) != nil || !slices.Equal(visible.Services, []devicecatalog.Service{service}) ||
				visible.DeviceCIDR != "" || len(visible.Peers)+len(visible.Routes)+len(visible.Published) != 0 {
				t.Fatalf("catalog did not return only the authorized app: %v", err)
			}
			want := []netip.Prefix{netip.MustParsePrefix("10.66.66.1/32"), netip.MustParsePrefix("10.66.67.0/25")}
			clean, err := ApplyEnhancedRoutes(raw, "0.0.0.0/0")
			p, parseErr := parseProfile(clean)
			if err != nil || parseErr != nil || !slices.Equal(p.AllowedIPs, want) {
				t.Fatal("legacy API extended or retained a device subnet")
			}
			peers, _ := json.Marshal(reply.Peers)
			if codeOf(r.e.configureMeshPeers(string(peers))) != CodeProfile {
				t.Fatal("legacy API queued peers before start")
			}
			start := r.e.d.start
			r.e.d.start = func(ctx context.Context, cfg tunnel.Config) (core, error) {
				if !slices.Equal(cfg.AllowedIPs, want) || (cfg.PathForce == tunnel.PathForceRelayTLS) != (path == "relay-tls") {
					t.Error("unsafe cached routes or changed transport")
				}
				if _, ok := cfg.TUN.(*viewerTUN); !ok {
					t.Error("Android TUN missing inbound guard")
				}
				return start(ctx, cfg)
			}
			var secret []byte
			if path == "relay-tls" {
				secret = newKey(t)
			}
			if err := r.e.startTransport(7, raw, newKey(t), newKey(t), secret, path, nil); err != nil {
				t.Fatal(err)
			}
			if err := r.e.configureEnhancedPlan(plan); err != nil {
				t.Fatal(err)
			}
			if err := r.e.networkChanged("192.0.2.1"); err != nil {
				t.Fatal(err)
			}
			r.settle()
			legacy, _ := json.Marshal(EnhancedPlan{Mode: "enhanced", DeviceCIDR: reply.DeviceCIDR, Peers: reply.Peers})
			if err := r.e.configureEnhancedPlan(string(legacy)); err != nil {
				t.Fatal(err)
			}
			if codeOf(r.e.configureMeshPeers(string(peers))) != CodeProfile || r.e.s.catalog != nil ||
				r.e.s.punchHasToken || r.e.s.punchToken != [32]byte{} || len(r.cores) != 1 {
				t.Fatal("legacy plan granted device access or retained a mesh credential")
			}
			assertMeshUpserts(t, r.cores[0], 0)
		})
	}
	if requests.Load() != 4 {
		t.Fatal("unexpected catalog traffic")
	}
}

func viewerPacket(src string, size int) []byte {
	p := make([]byte, size)
	p[0], p[9] = 0x45, 6
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	copy(p[12:], netip.MustParseAddr(src).AsSlice())
	copy(p[16:], netip.MustParseAddr("10.66.66.3").AsSlice())
	binary.BigEndian.PutUint16(p[20:], 80)
	binary.BigEndian.PutUint16(p[22:], 50000)
	p[32], p[33] = 0x50, 0x10
	return p
}

func TestAndroidViewerRejectsProviderTrafficBeforeDelivery(t *testing.T) {
	traffic := newSessionTraffic(func() {})
	defer traffic.close()
	base := &packetTUN{write: packetResult{n: 1}}
	v := &viewerTUN{Device: &countedTUN{Device: base, traffic: traffic},
		self: netip.MustParseAddr("10.66.66.3"), server: netip.MustParseAddr("10.66.66.1")}
	peer := viewerPacket("10.66.66.9", 40)
	syn := viewerPacket("10.66.66.1", 40)
	syn[33] = 2
	binary.BigEndian.PutUint16(syn[22:], 3389)
	dns := viewerPacket("10.66.66.1", 40)
	binary.BigEndian.PutUint16(dns[20:], 53)
	dns[9], dns[30] = 17, 0x80
	binary.BigEndian.PutUint16(dns[24:], 20)
	fragment := slices.Clone(dns)
	fragment[6] = 0x20
	vip := viewerPacket("10.66.67.2", 64)
	vipSyn := slices.Clone(vip)
	vipSyn[33] = 2
	other := slices.Clone(vip)
	other[19]++
	for _, bad := range [][]byte{peer, syn, fragment, other, vipSyn, vip[:19]} {
		if v.accepts(bad) {
			t.Fatal("viewer accepted an unexpected inbound packet")
		}
	}
	if !v.accepts(dns) || !v.accepts(vip) {
		t.Fatal("viewer lost DNS or app replies")
	}
	bufs := [][]byte{peer, syn, dns, fragment, vip, other}
	for i, p := range bufs {
		bufs[i] = append(make([]byte, 4), p...)
	}
	if n, err := v.Write(bufs, 4); n != len(bufs) || err != nil {
		t.Fatalf("packet delivery: %d %v", n, err)
	}
	if rx, tx := traffic.snapshot(); rx != int64(len(dns)+len(vip)) || tx != 0 {
		t.Fatal("blocked packets reached the platform TUN")
	}
}

package engine

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"lazywolf/internal/store"
)

// A legacy UDP target + grant in persisted service data cannot opt in to
// the in-memory echo capability used by the isolated mesh fixtures.
func TestDeviceDatagramsRequireNativeListenerAndGrant(t *testing.T) {
	src := newFakeSource()
	viewer, provider := netip.MustParseAddr("10.66.66.2"), netip.MustParseAddr("10.66.66.3")
	for name, ip := range map[string]netip.Addr{"viewer": viewer, "provider": provider} {
		priv, pub := mustKeyPair(t)
		priv.Zero()
		src.addDevice(name, name, ip.String(), pub, mustPSK(t), store.StatusActive)
	}
	defer src.v.Wipe()
	src.addService(store.Service{ID: "probe", VirtualIP: vip2, Port: 31001, Proto: store.UDP, TargetHost: provider.String(), TargetPort: 31001})
	src.grant("viewer", "probe")
	udp := func(from, to netip.Addr, sport, dport uint16) []byte {
		p := make([]byte, 28)
		p[0], p[9] = 0x45, 17
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		copy(p[12:], from.AsSlice())
		copy(p[16:], to.AsSlice())
		binary.BigEndian.PutUint16(p[20:], sport)
		binary.BigEndian.PutUint16(p[22:], dport)
		binary.BigEndian.PutUint16(p[24:], 8)
		return p
	}
	request := udp(viewer, provider, 41000, 31001)
	reply := udp(provider, viewer, 31001, 41000)
	for _, tt := range []struct {
		name                   string
		nativeID               string
		grant, enhanced, allow bool
	}{
		{"old grant", "", true, true, false},
		{"wrong app", "other", true, true, false},
		{"no grant", "probe", false, true, false},
		{"direct only", "probe", true, false, false},
		{"authorized isolated probe", "probe", true, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := src.EngineView()
			defer v.Wipe()
			v.AppSessions = map[string]bool{"viewer": true, "provider": true}
			if tt.nativeID != "" {
				v.NativeDatagrams = map[string]bool{tt.nativeID: true}
			}
			if !tt.grant {
				v.Grants = nil
			}
			if tt.enhanced {
				v.Settings.ConnectPath = store.ConnectPathEnhanced
			}
			s := buildSnapshot(&v, srv, allLocal)
			if s.authorize(viewer, vip2, 31001, store.UDP).ok() {
				t.Fatal("tunnel datagram exposed through OS proxy")
			}
			if s.hub.permits(viewer, reply) {
				t.Fatal("unsolicited datagram from provider accepted")
			}
			if s.hub.permits(provider, request) != tt.allow || s.hub.permits(viewer, reply) != tt.allow {
				t.Fatal("datagram exchange did not respect the listener, grant and mode")
			}
			v.Grants = nil
			next := buildSnapshot(&v, srv, allLocal)
			if next.hub.permits(provider, request) || next.hub.permits(viewer, reply) {
				t.Fatal("datagram route survived withdrawal")
			}
		})
	}
}

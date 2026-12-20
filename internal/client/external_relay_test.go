package client

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/relay"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/tunnel"
)

func TestEnhancedPlanSelectsOnlyAvailableHubTransport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, devicecatalog.Reply{
			Format: devicecatalog.Format, ConnectPath: store.ConnectPathEnhanced,
			DeviceCIDR: "10.66.66.0/24", Purpose: devicecatalog.PurposeHome,
			Services: []devicecatalog.Service{},
		})
	}))
	defer srv.Close()
	p, k := testProfile(t)
	s := &Secrets{PrivateKey: k.priv, PresharedKey: k.psk, HasPSK: true}
	defer s.Zero()
	p.DeviceID, p.CatalogVersion = "dev_0123456789abcdef", devicecatalog.Version
	p.ConsoleOrigin, p.ConsoleSPKISHA256 = srv.URL, tlspin.Of(srv.Certificate()).String()
	p.Path, p.RelayURL, p.RelaySPKISHA256 = tunnel.PathForceRelayTLS, srv.Listener.Addr().String(), p.ConsoleSPKISHA256
	marker := "relay://" + p.RelayURL
	for _, tc := range []struct {
		endpoints []string
		want      string
	}{
		{[]string{marker}, tunnel.PathForceRelayTLS},
		{[]string{marker, "127.0.0.1:51888"}, tunnel.PathForceDirect},
		{[]string{"127.0.0.1:51888", marker}, tunnel.PathForceDirect},
		{[]string{"relay://other.example:443"}, tunnel.PathForceDirect},
	} {
		p.Endpoints = tc.endpoints
		plan, err := fetchConnectPlan(t.Context(), p, s)
		if err != nil || plan.Mode != store.ConnectPathEnhanced || plan.PathForce != tc.want {
			t.Fatalf("endpoints %v: mode=%q transport=%q err=%v", tc.endpoints, plan.Mode, plan.PathForce, err)
		}
	}
}

// Desktop already fetched the catalog and calls StartTunnel directly. A
// relay-only invite must still carry a real WireGuard handshake and traffic.
func TestDesktopRelayOnlyTunnel(t *testing.T) {
	r := newE2E(t)
	p, s := r.profile(t)
	defer s.Zero()
	loop := netip.MustParseAddr("127.0.0.1")
	secret, err := relay.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	keys := newKeyRig(t)
	server, err := relay.NewServer(relay.ServerConfig{
		TLSConfig: &tls.Config{Certificates: keys.srv.TLS.Certificates},
		TLSListen: "127.0.0.1:0", HubLeg: netip.AddrPortFrom(loop, r.eng.ListenPort()),
		SecretHash: relay.HashSecret(secret),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	p.Path, p.RelayURL, p.RelaySPKISHA256 = tunnel.PathForceRelayTLS, server.TLSAddr().String(), keys.pin.String()
	p.Endpoints = claimclient.Endpoints("127.0.0.1", []string{"relay://" + p.RelayURL})
	opt := RunOptions{
		Enhanced: true, DisableInboundBridge: true, BindAddr: loop,
		Relay: RelayDial{Addr: p.RelayURL, Pin: keys.pin, Secret: secret},
		AutoForwards: []Forward{{
			Proto: "tcp", Listen: netip.AddrPortFrom(loop, 0), Target: netip.MustParseAddrPort("10.66.67.2:80"),
		}},
	}
	forced := opt
	forced.PathForce = tunnel.PathForceDirect
	if tn, err := StartTunnel(t.Context(), p, s, "", forced); err == nil {
		tn.Close()
		t.Fatal("explicit direct path must not be silently replaced")
	}
	tn, err := StartTunnel(t.Context(), p, s, "", opt)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	c, err := net.DialTimeout("tcp4", tn.ListenAddrs()[0].String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	const message = "shelf"
	if _, err := io.WriteString(c, message); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(message))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != message {
		t.Fatalf("missing echo through the relay: %v", err)
	}
	if st := tn.State(); st.Path != tunnel.PathForceRelayTLS || st.LastHandshake.IsZero() || server.DeviceCount() != 1 {
		t.Fatal("expected a WireGuard handshake via the TLS relay")
	}
}

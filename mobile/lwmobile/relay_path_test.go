package lwmobile

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"

	"lazywolf/internal/tunnel"
)

func TestApplyRelayTLSForce(t *testing.T) {
	spki := strings.Repeat("ab", 32)
	prof := &profile{RelayURL: "203.0.113.9:9443", RelaySPKISHA256: spki}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 3)
	}
	cfg := tunnel.Config{
		Resolve: func(ctx context.Context, ep string) (netip.AddrPort, error) {
			return netip.ParseAddrPort(ep)
		},
	}
	pb, err := applyRelayTLSForce(&cfg, conn.NewDefaultBind(), prof, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pb == nil || cfg.PathForce != tunnel.PathForceRelayTLS || cfg.ResetMobileRelay == nil {
		t.Fatalf("path %+v force %q", pb, cfg.PathForce)
	}
	first, err := pb.TLSDial()
	if err != nil {
		t.Fatal(err)
	}
	cfg.ResetMobileRelay()
	if next, err := pb.TLSDial(); err != nil || first != next {
		t.Fatal("a network change must keep the bind's existing stream")
	}
	if len(cfg.Endpoints) != 1 || cfg.Endpoints[0] != "relay-tls://203.0.113.9:9443" {
		t.Fatalf("endpoints %v", cfg.Endpoints)
	}
	ap, err := cfg.Resolve(context.Background(), cfg.Endpoints[0])
	if err != nil || ap.String() != "203.0.113.9:9443" {
		t.Fatalf("resolve %v %v", ap, err)
	}
	if _, err := applyRelayTLSForce(&cfg, conn.NewDefaultBind(), &profile{}, secret, nil); err == nil {
		t.Fatal("expected missing relay fields")
	}
}

func TestRelayDialResolvesAgainAndNeverFallsBack(t *testing.T) {
	var resolved, dialed int
	unavailable := errors.New("offline")
	dial := relayDial(func(ctx context.Context, ep string) (netip.AddrPort, error) {
		if _, bounded := ctx.Deadline(); !bounded || ep != "relay.example:9443" {
			t.Fatal("unbounded or unexpected DNS request")
		}
		resolved++
		if resolved == 1 {
			return netip.AddrPort{}, unavailable
		}
		return netip.MustParseAddrPort("127.0.0.1:9443"), nil
	}, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if _, bounded := ctx.Deadline(); !bounded || network != "tcp" || addr != "127.0.0.1:9443" {
			t.Fatal("dial bypassed checked resolver")
		}
		dialed++
		return nil, unavailable
	})
	for range 2 {
		if _, err := dial(context.Background(), "tcp", "relay.example:9443"); !errors.Is(err, unavailable) {
			t.Fatal(err)
		}
	}
	if resolved != 2 || dialed != 1 {
		t.Fatalf("resolved %d, dialed %d", resolved, dialed)
	}
}

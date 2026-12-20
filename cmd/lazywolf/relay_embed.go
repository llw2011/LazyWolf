package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"lazywolf/internal/relay"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
	"lazywolf/internal/tlspin"
)

const relayTLSSubdir = "relay-tls"

// startEmbeddedRelay starts an in-process LWRP TLS entry when settings say
// relay_mode=embedded and relay_listen is set. Hub leg = 127.0.0.1:wgPort.
// Returns (nil, zero, nil) when the relay is not configured to start.
func startEmbeddedRelay(dataDir string, st *store.Store, wgPort uint16, logf func(string, ...any)) (*relay.Server, tlspin.Pin, error) {
	set := st.Settings()
	switch set.RelayMode {
	case "", "off":
		return nil, tlspin.Pin{}, nil
	case "external":
		logf("relay: mode external is not started by this process (M3)")
		return nil, tlspin.Pin{}, nil
	case "embedded":
		// continue
	default:
		return nil, tlspin.Pin{}, fmt.Errorf("relay: unknown mode %q", set.RelayMode)
	}
	if set.RelayListen == "" {
		// Console enable fills DefaultRelayListen; empty means an older
		// or hand-edited state still has mode on without a port.
		logf("relay: embedded mode with empty relay_listen; TLS entry stays off")
		return nil, tlspin.Pin{}, nil
	}
	if wgPort == 0 {
		return nil, tlspin.Pin{}, fmt.Errorf("relay: WireGuard port is unknown")
	}
	secret, err := st.EnsureRelaySecret()
	if err != nil {
		return nil, tlspin.Pin{}, fmt.Errorf("relay secret: %w", err)
	}
	defer clearBytes(secret)

	hosts := relayCertHosts(set)
	certDir := filepath.Join(dataDir, relayTLSSubdir)
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return nil, tlspin.Pin{}, fmt.Errorf("relay TLS dir: %w", err)
	}
	res, err := tlscert.Ensure(certDir, hosts, time.Now())
	if err != nil {
		return nil, tlspin.Pin{}, fmt.Errorf("relay TLS cert: %w", err)
	}
	if res.Generated {
		logf("relay: issued TLS certificate (pin %s)", res.Pin.String())
	}
	hub := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), wgPort)
	srv, err := relay.NewServer(relay.ServerConfig{
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{res.Cert}},
		TLSListen:  set.RelayListen,
		HubLeg:     hub,
		SecretHash: relay.HashSecret(secret),
		Logf:       logf,
	})
	if err != nil {
		return nil, tlspin.Pin{}, err
	}
	if err := srv.Start(); err != nil {
		return nil, tlspin.Pin{}, err
	}
	logf("relay: embedded TLS on %s -> hub 127.0.0.1:%d (pin %s)", srv.TLSAddr(), wgPort, res.Pin.String())
	return srv, res.Pin, nil
}

func relayCertHosts(set store.Settings) []string {
	out := []string{"localhost", "127.0.0.1"}
	if set.Endpoint != "" {
		if host, _, err := net.SplitHostPort(set.Endpoint); err == nil && host != "" {
			out = append(out, host)
		}
	}
	if set.RelayListen != "" {
		if host, _, err := net.SplitHostPort(set.RelayListen); err == nil && host != "" && host != "0.0.0.0" {
			out = append(out, host)
		}
	}
	return out
}

func clearBytes(b []byte) { clear(b) }

package main

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lazywolf/internal/relay"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

func TestHomeHostRelayListenerLifecycle(t *testing.T) {
	dir := t.TempDir()
	open := func() *store.Store {
		t.Helper()
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Close)
		return st
	}
	off := func(st *store.Store) {
		t.Helper()
		// A zero hub port fails before binding if the relay is accidentally enabled.
		srv, pin, err := startEmbeddedRelay(dir, st, 0, t.Logf)
		if err != nil || srv != nil || !pin.IsZero() {
			t.Fatal("direct mode attempted to start the embedded relay")
		}
	}
	st := open()
	set := st.Settings()
	if set.ConnectPath != store.ConnectPathDirect || set.RelayMode != "off" || set.RelayListen != "" {
		t.Fatal("a fresh home host is not direct-only")
	}
	off(st)
	if _, err := os.Stat(filepath.Join(dir, relayTLSSubdir)); !os.IsNotExist(err) || st.HasRelaySecret() {
		t.Fatal("direct mode created relay credentials")
	}
	const address = "127.0.0.1:0"
	set.ConnectPath, set.RelayListen = store.ConnectPathEnhanced, address
	if err := st.UpdateConsoleSettings(set, nil); err != nil {
		t.Fatal(err)
	}
	st = open()
	set = st.Settings()
	if set.RelayMode != "embedded" || set.RelayListen != address {
		t.Fatal("enhancement did not preserve the loopback address")
	}
	srv, pin, err := startEmbeddedRelay(dir, st, set.ListenPort, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if srv == nil {
		t.Fatal("no TLS relay after enabling enhancement and restarting")
	}
	t.Cleanup(func() { _ = srv.Close() })
	cfg := tlspin.TLSConfig(pin)
	cfg.NextProtos = []string{relay.ALPN}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", srv.TLSAddr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	if state.NegotiatedProtocol != relay.ALPN || state.Version != tls.VersionTLS13 {
		t.Fatal("unexpected TLS relay negotiation")
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	set.ConnectPath = store.ConnectPathDirect
	if err := st.UpdateConsoleSettings(set, nil); err != nil {
		t.Fatal(err)
	}
	st = open()
	if st.Settings().RelayListen != address || st.Settings().RelayMode != "off" {
		t.Fatal("direct mode must disable the listener without losing its custom address")
	}
	off(st)
}

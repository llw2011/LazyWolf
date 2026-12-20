package homerelay

import (
	"context"
	"crypto/tls"
	"lazywolf/internal/console"
	"lazywolf/internal/paths"
	"lazywolf/internal/relaypair"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

func privateDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := paths.Restrict(d); err != nil {
		t.Fatal(err)
	}
	return d
}
func listener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}
func certForTest(t *testing.T) tls.Certificate {
	t.Helper()
	cert, err := tlscert.Ensure(privateDir(t), []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return cert.Cert
}
func TestHomeRelayPairRestoreModesAndDisconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	st, err := store.Open(privateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	control, public := listener(t), listener(t)
	addr := public.Addr().String()
	r, err := relaypair.NewRegistry(privateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := relaypair.NewService(control.Addr().String(), certForTest(t), r)
	if err != nil {
		t.Fatal(err)
	}
	g, err := relaypair.NewGateway(s, addr)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, control, public) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	i, err := s.Invite(relaypair.HostKey{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pair := console.RelayRequest{Action: "pair", Address: addr, Code: i.Link()}
	homeCert := certForTest(t)
	newManager := func() *Manager {
		m := New(st, homeCert, 32101)
		if err := m.Attach(ctx, http.NotFoundHandler()); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := newManager()
	defer m.Close()
	if _, err := m.Admin(ctx, pair); err == nil || m.Source() != nil {
		t.Fatal("pair in direct mode")
	}
	if _, err := os.Lstat(m.dir); !os.IsNotExist(err) {
		t.Fatal("unexpected state directory")
	}
	setMode := func(mode string) {
		set := st.Settings()
		set.ConnectPath = mode
		if err := st.UpdateConsoleSettings(set, nil); err != nil {
			t.Fatal(err)
		}
	}
	setMode(store.ConnectPathEnhanced)
	bad := pair
	bad.Address = "127.0.0.1:2"
	if _, err := m.Admin(ctx, bad); err == nil || len(r.Hosts()) != 0 || m.Source() != nil {
		t.Fatal("mismatched address consumed invitation")
	}
	got, err := m.Admin(ctx, pair)
	if err != nil || !got.Online || got.Address != addr || !r.Online() {
		t.Fatalf("pair status=%+v err=%v", got, err)
	}
	if st.Settings().Endpoint != "" {
		t.Fatal("unexpected direct endpoint")
	}
	old := m.Source()
	if err := os.WriteFile(m.dir+"\\host-pending.dpapi", []byte("interrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if !m.status().Pending {
		t.Fatal("interrupted pairing is invisible")
	}
	if got, err := m.Admin(ctx, console.RelayRequest{Action: "discard"}); err != nil || got.Pending || !got.Online || !old.Ready() {
		t.Fatal("discard disturbed live connection", err)
	}
	if _, err := m.Admin(ctx, pair); err == nil || !old.Ready() {
		t.Fatal("replay disturbed active pairing")
	}
	m.Close()
	if old.Ready() {
		t.Fatal("stale source")
	}
	if _, err := m.Admin(ctx, pair); err == nil {
		t.Fatal("closed manager accepted pairing")
	}
	m = newManager()
	defer m.Close()
	if err := m.WaitOnline(ctx); err != nil {
		t.Fatal("restore", err)
	}
	setMode(store.ConnectPathDirect)
	if m.Source() != nil {
		t.Fatal("still active in direct mode")
	}
	setMode(store.ConnectPathEnhanced)
	if err := m.WaitOnline(ctx); err != nil {
		t.Fatal("resume", err)
	}
	if _, err := m.Admin(ctx, console.RelayRequest{Action: "disconnect"}); err != nil || m.Source() != nil {
		t.Fatal("disconnect", err)
	}
	m.Close()
	m = newManager()
	defer m.Close()
	if m.Source() != nil || len(r.Hosts()) != 1 {
		t.Fatal("disconnect must only forget local state")
	}
}

func TestHomeRelayProbeRejectsSameCertificateOnOtherListener(t *testing.T) {
	cert := certForTest(t)
	l := listener(t)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-LazyWolf-Entry", "wrong")
		w.WriteHeader(http.StatusNoContent)
	})}
	defer srv.Close()
	go srv.Serve(tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}}))
	if probe(t.Context(), l.Addr().String(), cert, "entry") {
		t.Fatal("wrong listener accepted")
	}
}

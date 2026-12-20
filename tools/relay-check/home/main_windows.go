// Command home creates a short-lived, private home for the relay acceptance
// check. Its caller must connect stdin and stdout to private pipes. The caller
// transfers the one INVITE line directly to the matching check client.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"lazywolf/internal/auth"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/console"
	"lazywolf/internal/engine"
	"lazywolf/internal/homerelay"
	"lazywolf/internal/paths"
	"lazywolf/internal/portowner"
	"lazywolf/internal/relaypair"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
)

const adminHost = "127.0.0.1:7660" // in-memory requests only, never listen here

type fixture struct {
	control, relay, marker string
	hits                   atomic.Uint64
}

func main() {
	log.SetOutput(io.Discard)
	flags := flag.NewFlagSet("relay-check-home", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var f fixture
	flags.StringVar(&f.control, "control", "", "pairing address")
	flags.StringVar(&f.relay, "relay", "", "device address")
	flags.StringVar(&f.marker, "expect", "", "synthetic page marker")
	if flags.Parse(os.Args[1:]) != nil || flags.NArg() != 0 || !validAddress(f.control) ||
		!validAddress(f.relay) || f.control == f.relay || !regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$").MatchString(f.marker) {
		fmt.Println("FAIL arguments")
		os.Exit(2)
	}
	for _, file := range []*os.File{os.Stdin, os.Stdout} {
		if info, err := file.Stat(); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
			fmt.Println("FAIL private-pipes-required")
			os.Exit(2)
		}
	}
	if err := f.run(); err != nil {
		// Stages only. Library errors can contain enrollment data.
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
	fmt.Println("DONE")
}

func validAddress(s string) bool {
	addr, err := relaypair.Address(s)
	return err == nil && addr == s
}

func (f *fixture) run() (result error) {
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
	defer cancel()
	lines := make(chan string)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 1024), 1024)
		for sc.Scan() {
			select {
			case <-ctx.Done():
				return
			case lines <- sc.Text():
			}
		}
	}()
	var invitation string
	select {
	case <-ctx.Done():
		return errors.New("timeout")
	case invitation = <-lines:
		if _, err := relaypair.Parse(invitation, f.control); err != nil {
			return errors.New("pair-invitation")
		}
	}

	// Do not accept a caller-supplied state directory. Restrict and delete
	// only a newly created child of the existing repository scratch area.
	base, err := filepath.Abs(".gotmp")
	if err != nil || !ordinaryPath(base) {
		return errors.New("scratch-root")
	}
	dir, err := os.MkdirTemp(base, "lw-home-check-")
	if err != nil {
		return errors.New("scratch-create")
	}
	original, statErr := os.Lstat(dir)
	defer func() {
		current, err := os.Lstat(dir)
		if statErr != nil || err != nil || !os.SameFile(original, current) || !ordinaryPath(dir) ||
			filepath.Dir(dir) != base || !strings.HasPrefix(filepath.Base(dir), "lw-home-check-") || os.RemoveAll(dir) != nil {
			result = errors.New("scratch-cleanup")
		}
	}()
	if statErr != nil || !original.IsDir() || !ordinaryPath(dir) || paths.Restrict(dir) != nil {
		return errors.New("scratch-access")
	}
	return f.serve(ctx, dir, invitation, lines)
}

func ordinaryPath(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && strings.EqualFold(path, resolved)
}

func (f *fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.RequestURI != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	f.hits.Add(1)
	io.WriteString(w, f.marker)
}

func (f *fixture) serve(ctx context.Context, dir, invitation string, lines <-chan string) error {
	st, err := store.Open(dir)
	if err != nil {
		return errors.New("store")
	}
	defer st.Close()
	password := rand.Text()
	hash, err := auth.Hash([]byte(password), auth.DefaultParams)
	if err != nil || st.SetAdminPasswordHash(hash) != nil {
		return errors.New("local-admin")
	}
	cert, err := tlscert.Ensure(dir, []string{adminHost, f.relay}, time.Now())
	if err != nil {
		return errors.New("certificate")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return errors.New("shelf-listener")
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	web := &http.Server{Handler: f, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second}
	defer web.Close()
	go web.Serve(ln)
	// An owned loopback sink prevents fallback to the system resolver.
	dns, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return errors.New("dns-sink")
	}
	defer dns.Close()
	cfg := engine.DefaultConfig(st.Settings())
	cfg.ListenAddr, cfg.ListenPort = netip.MustParseAddr("127.0.0.1"), 0
	cfg.DNSUpstream = dns.LocalAddr().(*net.UDPAddr).AddrPort()
	cfg.PrivateKey = st.ServerPrivateKey()
	eng, err := engine.Start(cfg, st)
	cfg.PrivateKey.Zero()
	if err != nil {
		return errors.New("engine")
	}
	defer eng.Close()
	loopback := func() bool {
		return portowner.OwnsLoopback(uint32(os.Getpid()), []uint16{port}, []uint16{eng.ListenPort(), cfg.DNSUpstream.Port()})
	}
	if !loopback() {
		return errors.New("listener-scope")
	}
	// No direct endpoint or embedded listener. The only device entrance
	// is the production home manager's outbound connection.
	set := st.Settings()
	set.ConnectPath, set.ListenPort = store.ConnectPathEnhanced, eng.ListenPort()
	set.RelayListen = "127.0.0.1:0"
	if st.UpdateConsoleSettings(set, nil) != nil {
		return errors.New("settings")
	}
	secret, err := st.EnsureRelaySecret()
	if err != nil {
		return errors.New("relay-secret")
	}
	clear(secret)
	var failed atomic.Bool
	st.OnChange(func() {
		if eng.Sync() != nil {
			failed.Store(true)
			if st.StateUncertain() {
				eng.Close()
			}
		}
	})
	dev, err := st.AddDevice("RelayCheck")
	if err != nil {
		return errors.New("device")
	}
	svc, err := st.AddService(store.Service{Name: "TestShelf", Port: 80, Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: port})
	if err != nil || st.AddGrant(dev.ID, svc.ID) != nil || failed.Load() {
		return errors.New("grant")
	}
	var link reverseLink
	srv, err := console.New(console.Config{
		Store: st, Hosts: []string{adminHost}, TLS: true, IsLocal: engine.LocalTargetDetector(),
		TLSInfo:        &console.TLSInfo{CertSHA256: cert.Fingerprint, SPKISHA256: cert.Pin.String(), NotAfter: cert.NotAfter},
		ExternalSource: link.source, RelayAdmin: link.admin,
	})
	if err != nil {
		return errors.New("console")
	}
	defer srv.Close()
	defer link.stop()
	start := func() error {
		if link.current.Load() != nil {
			return errors.New("already-started")
		}
		m := homerelay.New(st, cert.Cert, eng.ListenPort())
		link.current.Store(m)
		if err := m.Attach(ctx, srv.DeviceHandler()); err != nil {
			return errors.New("attach")
		}
		return nil
	}
	if err := start(); err != nil {
		return err
	}
	uri, err := pairAndInvite(ctx, srv.Handler(), &link, password, invitation, dev.ID, f.relay, cert.Pin.String())
	if err != nil {
		return err
	}
	if st.Settings().Endpoint != "" {
		return errors.New("unexpected-direct-endpoint")
	}
	if _, err := fmt.Println("INVITE", uri); err != nil {
		return errors.New("pipe")
	}
	for {
		if failed.Load() || st.StateUncertain() {
			return errors.New("sync")
		}
		if _, err := fmt.Println("READY"); err != nil {
			return errors.New("pipe")
		}
		select {
		case <-ctx.Done():
			return errors.New("timeout")
		case cmd, ok := <-lines:
			switch {
			case !ok || cmd == "EXIT":
				return nil
			case cmd == "TESTS":
				if !loopback() {
					return errors.New("listener-scope")
				}
				fmt.Printf("TESTS hits=%d loopback=true\n", f.hits.Load())
			case cmd == "STOPLINK":
				if !link.stop() {
					return errors.New("stop-link")
				}
			case cmd == "STARTLINK":
				if err := start(); err != nil {
					return err
				}
				if err := link.waitOnline(ctx, f.relay); err != nil {
					return err
				}
			case cmd == "REVOKE":
				if st.RemoveGrant(dev.ID, svc.ID) != nil {
					return errors.New("revoke")
				}
			case cmd == "RESTORE":
				if st.AddGrant(dev.ID, svc.ID) != nil {
					return errors.New("restore")
				}
			default:
				return errors.New("command")
			}
		}
	}
}

// The administrative mux never has a network listener, including loopback.
// Use its normal authenticated creation path and only accept a single QR with
// the exact public destination and the home's own certificate pin.
func pairAndInvite(ctx context.Context, handler http.Handler, link *reverseLink, password, invitation, id, relay, pin string) (string, error) {
	const origin = "https://" + adminHost
	var cookie *http.Cookie
	post := func(path string, body map[string]string) *httptest.ResponseRecorder {
		data, _ := json.Marshal(body)
		defer clear(data)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(data))
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set(console.CSRFHeader, "1")
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	login := post("/api/login", map[string]string{"password": password})
	for _, c := range login.Result().Cookies() {
		if c.Name == console.SessionCookie {
			cookie = c
		}
	}
	if login.Code != http.StatusOK || cookie == nil {
		return "", errors.New("admin-session")
	}
	pair := post("/api/settings/relay", map[string]string{"action": "pair", "address": relay, "code": invitation})
	var status console.RelayStatus
	if pair.Code != http.StatusOK || json.Unmarshal(pair.Body.Bytes(), &status) != nil || status.Address != relay {
		return "", errors.New("admin-relay-pair")
	}
	if err := link.waitOnline(ctx, relay); err != nil {
		return "", err
	}
	out := post("/api/devices/"+id+"/claims", map[string]string{"kind": "link"})
	defer clear(out.Body.Bytes())
	var result struct {
		QRs []struct{ URI string }
	}
	if out.Code != http.StatusCreated || json.Unmarshal(out.Body.Bytes(), &result) != nil || len(result.QRs) != 1 {
		return "", errors.New("admin-invite")
	}
	uri := result.QRs[0].URI
	code, err := claimuri.Parse(uri)
	if err != nil || code.SPKI != pin || !strings.HasPrefix(code.URL, "https://"+relay+"/claim/") {
		return "", errors.New("invite-scope")
	}
	return uri, nil
}

// Replace only the running manager, retaining the production DPAPI identity
// just as a home service restart would. Never unpair on STOPLINK.
type reverseLink struct {
	current atomic.Pointer[homerelay.Manager]
}

func (l *reverseLink) source() *console.ExternalEntry {
	if m := l.current.Load(); m != nil {
		return m.Source()
	}
	return nil
}

func (l *reverseLink) admin(ctx context.Context, req console.RelayRequest) (console.RelayStatus, error) {
	if m := l.current.Load(); m != nil {
		return m.Admin(ctx, req)
	}
	return console.RelayStatus{}, errors.New("stopped")
}

func (l *reverseLink) waitOnline(parent context.Context, address string) error {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	m := l.current.Load()
	if m == nil || m.WaitOnline(ctx) != nil {
		return errors.New("link-not-ready")
	}
	status, err := m.Admin(ctx, console.RelayRequest{Action: "status"})
	if err != nil || !status.Online || status.Address != address {
		return errors.New("link-status")
	}
	return nil
}

func (l *reverseLink) stop() bool {
	m := l.current.Swap(nil)
	if m == nil {
		return false
	}
	m.Close()
	return true
}

package tunnel

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"lazywolf/internal/keys"
	"lazywolf/internal/wgnet"
)

// loopbackBind is the tests' UDP bind: 127.0.0.1 only. A wildcard socket
// (conn.NewDefaultBind) makes Windows Defender Firewall ask about every
// new test binary.
func loopbackBind() conn.Bind { return &wgnet.UDPBind{Addr: netip.MustParseAddr("127.0.0.1")} }

// Keep the test endpoint reserved as UDP and deliberately do not respond.
func testSilentUDPEndpoint(t *testing.T) netip.AddrPort {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	return socket.LocalAddr().(*net.UDPAddr).AddrPort()
}

// goTool finds the go command, or skips.
func goTool(t *testing.T) string {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		if gr := os.Getenv("GOROOT"); gr != "" {
			gobin, err = exec.LookPath(filepath.Join(gr, "bin", "go"))
		}
		if err != nil {
			t.Skip("go tool not available")
		}
	}
	return gobin
}

// TestWireGuardLogFormatsPinned locks the wireguard-go verbose format
// strings the client's handshake detection matches (observe): each must
// be verbatim, quoted, in the module source this build uses. Fails when
// wireguard-go rewords one; skips only when no go tool is available.
func TestWireGuardLogFormatsPinned(t *testing.T) {
	gobin := goTool(t)
	cmd := exec.Command(gobin, "list", "-m", "-f", "{{.Dir}}", "golang.zx2c4.com/wireguard")
	cmd.Env = append(os.Environ(), "GO111MODULE=on")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -m golang.zx2c4.com/wireguard: %v\n%s", err, out)
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		t.Fatal("go list -m gave no module directory for golang.zx2c4.com/wireguard (module not downloaded? run go mod download)")
	}
	if len(wgFormatSources) != 3 {
		t.Fatalf("wgFormatSources has %d entries, want 3 (response, retry, give-up)", len(wgFormatSources))
	}
	for format, file := range wgFormatSources {
		src, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(file)))
		if err != nil {
			t.Errorf("read %s: %v", file, err)
			continue
		}
		if !strings.Contains(string(src), strconv.Quote(format)) {
			t.Errorf("wireguard-go format %q is no longer in %s (%s): update the client's handshake detection (observe) and these constants", format, file, dir)
		}
	}
}

func TestIPCConfigNeverGrows(t *testing.T) {
	priv, _ := keys.NewPrivateKey()
	psk, _ := keys.NewPresharedKey()
	srv, _ := priv.PublicKey()
	c := &Config{PrivateKey: &priv, PresharedKey: &psk, ServerPublicKey: srv, PersistentKeepalive: 65535,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.66.1/32"), netip.MustParsePrefix("10.66.67.0/24")}}
	for range 30 { // more ranges than any LazyWolf profile has
		c.AllowedIPs = append(c.AllowedIPs, netip.MustParsePrefix("100.100.100.100/32"))
	}
	b := ipcConfig(c, netip.MustParseAddrPort("255.255.255.255:65535"))
	if want := ipcCap(len(c.AllowedIPs)); cap(b) != want {
		t.Fatalf("ipc buffer grew: cap %d, len %d, preallocated %d", cap(b), len(b), want)
	}
	if !strings.Contains(string(b), "preshared_key="+hex.EncodeToString(psk[:])+"\n") ||
		!strings.HasPrefix(string(b), "private_key="+hex.EncodeToString(priv[:])+"\nlisten_port=0\n") ||
		!strings.Contains(string(b), "\nendpoint=255.255.255.255:65535\npersistent_keepalive_interval=65535\n") ||
		strings.Count(string(b), "allowed_ip=") != len(c.AllowedIPs) {
		t.Fatal("ipc config incomplete or malformed")
	}
	c.PresharedKey = nil
	if b := ipcConfig(c, netip.MustParseAddrPort("1.2.3.4:5")); strings.Contains(string(b), "preshared_key=") {
		t.Fatal("preshared_key without a PSK")
	}
}

type countSink struct{ n atomic.Int32 }

func (s *countSink) Changed() { s.n.Add(1) }

func TestObserveHandshakeLines(t *testing.T) {
	var logs []string
	sink := &countSink{}
	tn := &Tunnel{ep: newEPManager([]string{"wolf:1"}, newFakeClock(), nil, 0), logf: func(f string, a ...any) { logs = append(logs, f) }, status: sink}
	defer tn.Close()
	tn.observe("%v - Sending handshake initiation")
	if tn.Connected() || sink.n.Load() != 0 {
		t.Fatal("connected (or status changed) before a response")
	}
	tn.observe(wgFmtHandshakeRetry)
	tn.observe(wgFmtHandshakeRetry)
	if s := tn.State(); s.Retries != 2 || s.Connected {
		t.Fatalf("%+v", s)
	}
	tn.observe(wgFmtHandshakeResponse)
	tn.observe(wgFmtHandshakeResponse) // rekey: logged once
	if s := tn.State(); !s.Connected || s.Retries != 0 || s.LastHandshake.IsZero() {
		t.Fatalf("%+v", s)
	}
	tn.observe(wgFmtHandshakeGiveUp)
	if s := tn.State(); s.Connected || !s.GaveUp || s.Next.IsZero() || s.Index != 1 || s.Count != 1 {
		t.Fatalf("after give-up: %+v", s)
	}
	tn.observe(wgFmtHandshakeRetry)
	if s := tn.State(); s.GaveUp {
		t.Fatal("gave_up survives a retry")
	}
	tn.observe(wgFmtHandshakeGiveUp)
	tn.observe(wgFmtHandshakeResponse)
	if s := tn.State(); s.GaveUp || !s.Connected || !s.Next.IsZero() {
		t.Fatalf("after handshake: %+v", s)
	}
	if len(logs) != 6 {
		t.Fatalf("log lines: %q", logs)
	}
	if sink.n.Load() < 8 {
		t.Fatalf("status sink told %d times", sink.n.Load())
	}
}

// TestDependencies: the core must build for Android without gVisor, DPAPI
// or Windows APIs. For android/arm64 the whole dependency graph is
// checked; for the host only gVisor and lazywolf's own Windows-only
// packages (wireguard-go itself uses x/sys/windows on Windows).
func TestDependencies(t *testing.T) {
	gobin := goTool(t)
	list := func(goos, goarch, format string) []string {
		t.Helper()
		cmd := exec.Command(gobin, "list", "-deps", "-f", format, ".")
		cmd.Env = append(os.Environ(), "GO111MODULE=on", "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch, "GOFLAGS=-mod=readonly") // fail on missing deps, never rewrite go.mod/go.sum
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps (%s/%s): %v\n%s", goos, goarch, err, out)
		}
		return strings.Fields(string(out))
	}
	allowedOwn := []string{"lazywolf/internal/tunnel", "lazywolf/internal/keys", "lazywolf/internal/wglog"}
	check := func(goos, goarch string, banSysWindows bool) {
		deps := list(goos, goarch, "{{.ImportPath}}")
		if len(deps) < 10 {
			t.Fatalf("%s/%s: suspiciously few deps %v", goos, goarch, deps)
		}
		for _, d := range deps {
			switch {
			case strings.HasPrefix(d, "gvisor.dev/"):
				t.Errorf("%s/%s: depends on gVisor (%s)", goos, goarch, d)
			case banSysWindows && strings.HasPrefix(d, "golang.org/x/sys/windows"):
				t.Errorf("%s/%s: depends on %s", goos, goarch, d)
			case strings.HasPrefix(d, "golang.org/x/mobile"): // only mobile/lwmobile may
				t.Errorf("%s/%s: depends on %s", goos, goarch, d)
			case strings.HasPrefix(d, "lazywolf/") && !slices.Contains(allowedOwn, d):
				t.Errorf("%s/%s: depends on %s (allowed: %v)", goos, goarch, d, allowedOwn)
			}
		}
	}
	check("android", "arm64", true)
	check("linux", "amd64", true)
	check(runtime.GOOS, runtime.GOARCH, runtime.GOOS != "windows")
}

func TestPushNet(t *testing.T) {
	p := NewPushNet([]netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("10.0.0.2")})
	if a, _ := p.Addrs(); !slices.Equal(a, []netip.Addr{netip.MustParseAddr("10.0.0.2")}) {
		t.Fatalf("initial %v", a)
	}
	p.Set(nil) // nobody watching: no panic
	var n atomic.Int32
	stop1, _ := p.Watch(func() { n.Add(1) })
	p.Set([]netip.Addr{netip.MustParseAddr("192.168.1.5")})
	if n.Load() != 1 {
		t.Fatal("watcher not called")
	}
	var m atomic.Int32
	stop2, _ := p.Watch(func() { m.Add(1) }) // replaces the first
	stop1()                                  // stale stop: must not remove the second
	p.Set(nil)
	if n.Load() != 1 || m.Load() != 1 {
		t.Fatalf("calls %d %d", n.Load(), m.Load())
	}
	if a, _ := p.Addrs(); len(a) != 0 {
		t.Fatalf("after Set(nil): %v", a)
	}
	stop2()
	stop2()
	p.Set(nil)
	if m.Load() != 1 {
		t.Fatal("called after stop")
	}
}

func TestPushNetSnapshotVersionsEveryEvent(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.2")
	p := NewPushNet([]netip.Addr{a})
	before, first, err := p.Snapshot()
	if err != nil || !slices.Equal(before, []netip.Addr{a}) {
		t.Fatalf("initial snapshot %v %d %v", before, first, err)
	}
	before[0] = netip.MustParseAddr("10.0.0.3")
	p.Set([]netip.Addr{a})
	after, second, err := p.Snapshot()
	if err != nil || second == first || !slices.Equal(after, []netip.Addr{a}) {
		t.Fatalf("same-address event snapshot %v %d %v", after, second, err)
	}
	p.Set(nil)
	last, third, err := p.Snapshot()
	if err != nil || third == second || len(last) != 0 {
		t.Fatalf("offline event snapshot %v %d %v", last, third, err)
	}
}

func TestParseAddrList(t *testing.T) {
	a, err := ParseAddrList(" 192.168.1.5, 10.0.0.1 ,2408::1")
	if err != nil || len(a) != 3 || len(NormalizeAddrs(a)) != 2 {
		t.Fatal(a, err)
	}
	if a, err := ParseAddrList(""); err != nil || len(a) != 0 {
		t.Fatal(a, err)
	}
	for _, bad := range []string{"1.2.3", "1.2.3.4,", "1.2.3.4;5.6.7.8", strings.Repeat("1", maxAddrList+1)} {
		if _, err := ParseAddrList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNormalizeAddrs(t *testing.T) {
	in := []netip.Addr{
		netip.MustParseAddr("192.0.2.60"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.1.1"),
		netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("::ffff:10.0.0.9"),
		netip.MustParseAddr("2408::1"), netip.MustParseAddr("10.0.0.9"),
	}
	want := []netip.Addr{netip.MustParseAddr("10.0.0.9"), netip.MustParseAddr("192.0.2.60")}
	if got := NormalizeAddrs(in); !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
}

// fakeTUN records Close; Read blocks until then (an erroring Read would
// make wireguard-go close the device).
type fakeTUN struct {
	closed atomic.Int32
	events chan tun.Event
	done   chan struct{}
	once   sync.Once
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{events: make(chan tun.Event, 1), done: make(chan struct{})}
}

func (f *fakeTUN) File() *os.File { return nil }
func (f *fakeTUN) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	<-f.done
	return 0, os.ErrClosed
}
func (f *fakeTUN) Write(bufs [][]byte, off int) (int, error) { return len(bufs), nil }
func (f *fakeTUN) MTU() (int, error)                         { return 1420, nil }
func (f *fakeTUN) Name() (string, error)                     { return "fake", nil }
func (f *fakeTUN) Events() <-chan tun.Event                  { return f.events }
func (f *fakeTUN) Close() error                              { f.closed.Add(1); f.once.Do(func() { close(f.done) }); return nil }
func (f *fakeTUN) BatchSize() int                            { return 1 }

func TestStartFailureClosesTUN(t *testing.T) {
	priv, _ := keys.NewPrivateKey()
	srv, _ := priv.PublicKey()
	base := func(ft *fakeTUN) Config {
		return Config{PrivateKey: &priv, ServerPublicKey: srv, Endpoints: []string{"a:1"}, TUN: ft,
			Bind: loopbackBind(), Clock: newFakeClock(),
			Resolve: func(context.Context, string) (netip.AddrPort, error) {
				return netip.AddrPort{}, errors.New("no such host")
			}}
	}
	ft := newFakeTUN()
	if _, err := Start(context.Background(), base(ft)); err == nil || !strings.Contains(err.Error(), "no such host") {
		t.Fatal(err)
	}
	if ft.closed.Load() != 1 {
		t.Fatalf("TUN closed %d times after a resolve failure", ft.closed.Load())
	}
	var zero keys.PrivateKey
	ft = newFakeTUN()
	c := base(ft)
	c.PrivateKey = &zero
	if _, err := Start(context.Background(), c); err == nil || !strings.Contains(err.Error(), "no private key") {
		t.Fatal(err)
	}
	if ft.closed.Load() != 1 {
		t.Fatal("TUN not closed after a config error")
	}
}

// lateNet sets new addresses after the snapshot, just before the watcher
// is registered: the window Start re-checks once.
type lateNet struct {
	*PushNet
	late []netip.Addr
}

func (n lateNet) Watch(changed func()) (func(), error) {
	if n.late != nil {
		n.PushNet.Set(n.late) // no watcher yet: this event is lost
	}
	return n.PushNet.Watch(changed)
}

func TestStartRechecksAfterWatch(t *testing.T) {
	for _, tc := range []struct {
		name string
		late []netip.Addr
		want string
	}{
		{"changed", []netip.Addr{netip.MustParseAddr("10.0.0.2")}, "client: local IPv4 addresses changed (10.0.0.1 -> 10.0.0.2)"},
		{"unchanged", nil, "client: network event, local IPv4 addresses unchanged (10.0.0.1); endpoint kept"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := testSilentUDPEndpoint(t)
			priv, _ := keys.NewPrivateKey()
			srvPriv, _ := keys.NewPrivateKey()
			srv, _ := srvPriv.PublicKey()
			var mu sync.Mutex
			var logs []string
			clk := newFakeClock()
			ft := newFakeTUN()
			tn, err := Start(context.Background(), Config{PrivateKey: &priv, ServerPublicKey: srv,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.66.1/32")},
				Endpoints:  []string{"a:1"}, TUN: ft, Bind: loopbackBind(), Clock: clk,
				Net:     lateNet{NewPushNet([]netip.Addr{netip.MustParseAddr("10.0.0.1")}), tc.late},
				Verbose: tc.late == nil,
				Logf: func(f string, a ...any) {
					mu.Lock()
					logs = append(logs, fmt.Sprintf(f, a...))
					mu.Unlock()
				},
				Resolve: func(context.Context, string) (netip.AddrPort, error) {
					return endpoint, nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			defer tn.Close()
			if clk.pending() != 1 {
				t.Fatalf("no re-check armed after Watch (pending %d)", clk.pending())
			}
			clk.Advance(2 * time.Second)
			mu.Lock()
			defer mu.Unlock()
			if !slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, tc.want) }) {
				t.Fatalf("missing %q in %q", tc.want, logs)
			}
		})
	}
}

// Uses the in-process fake TUN and loopback bind; no OS VPN is configured.
func TestStartRechecksVersionFromPreflight(t *testing.T) {
	first := testSilentUDPEndpoint(t)
	second := testSilentUDPEndpoint(t)
	if first == second {
		t.Fatal("test endpoints must differ")
	}
	priv, _ := keys.NewPrivateKey()
	srvPriv, _ := keys.NewPrivateKey()
	srv, _ := srvPriv.PublicKey()
	local := netip.MustParseAddr("10.0.0.2")
	p := NewPushNet([]netip.Addr{local})
	_, baseline, err := p.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	p.Set([]netip.Addr{local}) // replacement before core startup, same IP
	clk := newFakeClock()
	var calls atomic.Int32
	tn, err := Start(context.Background(), Config{PrivateKey: &priv, ServerPublicKey: srv,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.66.1/32")},
		Endpoints:  []string{"a:1"}, TUN: newFakeTUN(), Bind: loopbackBind(), Clock: clk,
		Net: p, InitialNetRevision: &baseline,
		Resolve: func(context.Context, string) (netip.AddrPort, error) {
			if calls.Add(1) == 1 {
				return first, nil
			}
			return second, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	if calls.Load() != 1 || tn.State().Addr != first {
		t.Fatal("initial resolve did not run")
	}
	clk.Advance(2 * time.Second)
	if calls.Load() != 2 || tn.State().Addr != second {
		t.Fatalf("new event was lost: calls %d state %+v", calls.Load(), tn.State())
	}
}

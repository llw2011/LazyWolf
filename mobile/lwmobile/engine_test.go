package lwmobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"lazywolf/internal/keys"
	"lazywolf/internal/tunnel"
	"lazywolf/internal/wgnet"
)

// fakeToken looks like a claim token; no error or log line may show it.
const fakeToken = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE"

type fakeCore struct {
	st      tunnel.State
	mu      sync.Mutex
	closed  int
	upserts int
}

func (c *fakeCore) State() tunnel.State { return c.st }
func (c *fakeCore) Close()              { c.mu.Lock(); c.closed++; c.mu.Unlock() }
func (c *fakeCore) ListenPort() uint16  { return 0 }
func (c *fakeCore) UpsertMeshPeer(tunnel.MeshPeer) error {
	c.mu.Lock()
	c.upserts++
	c.mu.Unlock()
	return nil
}
func (c *fakeCore) ClearMeshPeerRoute(keys.PublicKey) error                     { return nil }
func (c *fakeCore) SetMeshPeerEndpoint(keys.PublicKey, netip.AddrPort) error    { return nil }
func (c *fakeCore) RemoveMeshPeer(keys.PublicKey) error                         { return nil }
func (c *fakeCore) NudgeMeshPeer(keys.PublicKey)                                {}
func (c *fakeCore) MeshFailure(keys.PublicKey, netip.Addr, time.Time) time.Time { return time.Time{} }
func (c *fakeCore) MeshPeerLive(keys.PublicKey) (time.Time, netip.AddrPort, bool) {
	return time.Time{}, netip.AddrPort{}, false
}

// rig is an engine with fake platform hooks.
type rig struct {
	t *testing.T
	e *engine

	mu        sync.Mutex
	answers   map[string]netip.AddrPort // ep -> address; missing = failure
	block     map[string]bool           // ep -> block until ctx is done
	resolves  []string
	closes    map[int]int
	opened    []int
	starts    int
	startErr  error
	cores     []*fakeCore
	logs      []string
	gotPriv   keys.PrivateKey
	gotPSK    bool
	resolveCh chan string
	statusCh  chan string
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, answers: map[string]netip.AddrPort{}, block: map[string]bool{}, closes: map[int]int{},
		resolveCh: make(chan string, 100), statusCh: make(chan string, 1000)}
	r.e = newEngine(deps{
		openTUN: func(fd int) (tun.Device, error) {
			r.mu.Lock()
			r.opened = append(r.opened, fd)
			r.mu.Unlock()
			return tuntest.NewChannelTUN().TUN(), nil
		},
		closeFD: func(fd int) { r.mu.Lock(); r.closes[fd]++; r.mu.Unlock() },
		newBind: func() conn.Bind { return nil },
		resolve: func(ctx context.Context, ep string, _ netip.AddrPort) (netip.AddrPort, error) {
			r.mu.Lock()
			r.resolves = append(r.resolves, ep)
			ap, ok := r.answers[ep]
			blk := r.block[ep]
			r.mu.Unlock()
			r.resolveCh <- ep
			if blk {
				<-ctx.Done()
				return netip.AddrPort{}, ctx.Err()
			}
			if !ok {
				return netip.AddrPort{}, errors.New("no such host")
			}
			return ap, nil
		},
		start: func(ctx context.Context, cfg tunnel.Config) (core, error) {
			r.mu.Lock()
			r.starts++
			err := r.startErr
			r.gotPriv = *cfg.PrivateKey
			r.gotPSK = cfg.PresharedKey != nil
			r.mu.Unlock()
			if err != nil {
				cfg.TUN.Close()
				return nil, err
			}
			for i, ep := range cfg.Endpoints {
				ap, err := cfg.Resolve(ctx, ep)
				if err == nil {
					c := &fakeCore{st: tunnel.State{Index: i + 1, Count: len(cfg.Endpoints), Endpoint: ep, Addr: ap}}
					r.mu.Lock()
					r.cores = append(r.cores, c)
					r.mu.Unlock()
					return c, nil
				}
			}
			cfg.TUN.Close()
			return nil, errors.New("no endpoint")
		},
		logf: func(f string, a ...any) { r.mu.Lock(); r.logs = append(r.logs, fmt.Sprintf(f, a...)); r.mu.Unlock() },
	})
	r.e.setSink(sinkCh(r.statusCh))
	return r
}

type sinkCh chan string

func (c sinkCh) OnStatus(s string) { c <- s }

func (r *rig) answer(ep, addr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[ep] = netip.MustParseAddrPort(addr)
}

func (r *rig) counts() (resolves, starts int, closes map[int]int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := map[int]int{}
	for k, v := range r.closes {
		m[k] = v
	}
	return len(r.resolves), r.starts, m
}

func (r *rig) state() map[string]any {
	var m map[string]any
	if err := json.Unmarshal([]byte(r.e.status()), &m); err != nil {
		r.t.Fatal(err)
	}
	return m
}

// waitState reads status events until one has the wanted state.
func (r *rig) waitState(want string) map[string]any {
	r.t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case s := <-r.statusCh:
			var m map[string]any
			if err := json.Unmarshal([]byte(s), &m); err != nil {
				r.t.Fatal(err)
			}
			if m["state"] == want {
				return m
			}
		case <-deadline:
			r.t.Fatalf("state %q never reached; now %s", want, r.e.status())
		}
	}
}

func (r *rig) waitResolve(ep string) {
	r.t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case got := <-r.resolveCh:
			if got == ep {
				return
			}
		case <-deadline:
			r.t.Fatalf("endpoint %s never resolved", ep)
		}
	}
}

// settle waits until the current session's attempt (if any) is over. The
// attempt is counted (wg.Add) before start or networkChanged returns, so
// this needs no polling and has no race.
func settle(e *engine) {
	e.mu.Lock()
	s := e.s
	e.mu.Unlock()
	if s != nil {
		s.wg.Wait()
	}
}

func (r *rig) settle() { settle(r.e) }

func (r *rig) logText() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.logs, "\n")
}

// wantCode checks the code of err and that its message carries it.
func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil || codeOf(err) != code || ErrorCode(err.Error()) != code {
		t.Fatalf("want code %q, got %v", code, err)
	}
}

func (r *rig) noTokenInLogs() {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.logs {
		if strings.Contains(l, fakeToken) {
			r.t.Fatalf("log line repeats the token: %s", l)
		}
	}
}

var serverPub = func() keys.PublicKey {
	k, err := keys.NewPrivateKey()
	if err != nil {
		panic(err)
	}
	p, err := k.PublicKey()
	if err != nil {
		panic(err)
	}
	return p
}()

func profileJSON(t *testing.T, mod func(m map[string]any)) string {
	t.Helper()
	m := map[string]any{
		"schema":               1,
		"name":                 "home",
		"address":              "10.66.66.3/32",
		"dns":                  []string{"10.66.66.1"},
		"mtu":                  1420,
		"server_public_key":    serverPub.String(),
		"preshared_key":        false,
		"allowed_ips":          []string{"10.66.66.1/32", "10.66.67.0/24"},
		"persistent_keepalive": 25,
		"endpoints":            []string{"vpn.example.com:51820"},
	}
	if mod != nil {
		mod(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newKey(t *testing.T) []byte {
	t.Helper()
	k, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Zero()
	return append([]byte(nil), k[:]...)
}

func isZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func TestStartWaitsForNetwork(t *testing.T) {
	r := newRig(t)
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	priv := newKey(t)
	want := append([]byte(nil), priv...)
	if err := r.e.start(7, profileJSON(t, nil), priv, nil); err != nil {
		t.Fatal(err)
	}
	if !isZero(priv) {
		t.Fatal("caller's private key not zeroed")
	}
	if m := r.state(); m["state"] != stateWaiting || m["no_network"] != true {
		t.Fatalf("status %v", m)
	}
	if err := r.e.networkChanged(""); err != nil {
		t.Fatal(err)
	}
	if err := r.e.networkChanged("fe80::1"); err != nil { // IPv6 only: still no network
		t.Fatal(err)
	}
	if n, s, _ := r.counts(); n != 0 || s != 0 {
		t.Fatalf("resolves %d starts %d before any network", n, s)
	}
	if err := r.e.networkChanged("192.168.1.5,fe80::1"); err != nil {
		t.Fatal(err)
	}
	m := r.waitState(stateRunning)
	if m["endpoint"] != "vpn.example.com:51820" || m["addr"] != "203.0.113.5:51820" || m["profile"] != "home" {
		t.Fatalf("status %v", m)
	}
	r.mu.Lock()
	if string(r.gotPriv[:]) != string(want) || r.gotPSK {
		t.Fatal("the core did not get the caller's key")
	}
	if len(r.opened) != 1 || r.opened[0] != 7 {
		t.Fatalf("opened %v", r.opened)
	}
	r.mu.Unlock()
	if !r.e.s.priv.IsZero() {
		t.Fatal("session key not zeroed after start")
	}
	// Running: network events go to the core (PushNet), not a new attempt.
	if err := r.e.networkChanged("192.168.1.6"); err != nil {
		t.Fatal(err)
	}
	if _, s, _ := r.counts(); s != 1 {
		t.Fatalf("starts %d", s)
	}
	r.e.stop()
	_, _, closes := r.counts()
	if closes[7] != 0 { // openTUN owned it; the device closed it
		t.Fatalf("raw fd closed %d times after openTUN", closes[7])
	}
	if r.cores[0].closed != 1 {
		t.Fatalf("core closed %d times", r.cores[0].closed)
	}
	r.waitState(stateStopped)
	r.noTokenInLogs()
}

func TestStartRetriesOnlyOnNetworkEvent(t *testing.T) {
	r := newRig(t)
	if err := r.e.networkChanged("192.168.1.5"); err != nil {
		t.Fatal(err)
	}
	// Name not resolvable yet: Start returns, its attempt resolves once
	// in the background and waits.
	if err := r.e.start(8, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.settle()
	m := r.state()
	if m["state"] != stateWaiting || !strings.Contains(fmt.Sprint(m["error"]), "no such host") ||
		m["error_code"] != CodeNoEndpoint || ErrorCode(fmt.Sprint(m["error"])) != CodeNoEndpoint {
		t.Fatalf("status %v", m)
	}
	if n, s, _ := r.counts(); n != 1 || s != 0 {
		t.Fatalf("resolves %d starts %d", n, s)
	}
	// No timer: nothing happens without an event.
	time.Sleep(100 * time.Millisecond)
	if n, _, _ := r.counts(); n != 1 {
		t.Fatalf("resolved %d times without an event", n)
	}
	// An event retries (still failing), then the next one succeeds.
	r.e.networkChanged("192.168.1.6")
	r.waitResolve("vpn.example.com:51820") // Start's attempt
	r.waitResolve("vpn.example.com:51820")
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	r.settle()
	if n, s, _ := r.counts(); n != 2 || s != 0 {
		t.Fatalf("resolves %d starts %d", n, s)
	}
	r.e.networkChanged("192.168.1.7")
	r.waitState(stateRunning)
	if n, s, _ := r.counts(); n != 3 || s != 1 {
		t.Fatalf("resolves %d starts %d", n, s) // the core reused the preflight result
	}
	r.e.stop()
}

func TestWaitingRetriesOnSameAddressNetworkEvent(t *testing.T) {
	r := newRig(t)
	t.Cleanup(r.e.stop)
	const ep = "vpn.example.com:51820"
	if err := r.e.networkChanged("192.168.1.5"); err != nil {
		t.Fatal(err)
	}
	if err := r.e.start(85, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if m := r.state(); m["state"] != stateWaiting || m["error_code"] != CodeNoEndpoint {
		t.Fatalf("status %v", m)
	}
	r.answer(ep, "203.0.113.5:51820")
	// A network change can have the same IPv4 address after switching
	// networks. An explicit event still retries a pending preflight.
	if err := r.e.networkChanged("192.168.1.5"); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if m := r.state(); m["state"] != stateRunning || m["addr"] != "203.0.113.5:51820" {
		t.Fatalf("status %v", m)
	}
	if resolves, starts, _ := r.counts(); resolves != 2 || starts != 1 {
		t.Fatalf("resolves %d starts %d", resolves, starts)
	}
}

func TestSelfCheckStatic(t *testing.T) {
	r := newRig(t)
	priv := newKey(t)
	p := profileJSON(t, func(m map[string]any) {
		m["allowed_ips"] = []string{"10.66.66.1/32", "10.0.0.0/8"}
		m["endpoints"] = []string{"10.66.66.1:51820", "10.66.67.200:51820"}
	})
	err := r.e.start(9, p, priv, nil)
	wantCode(t, err, CodeLoop)
	if !errors.Is(err, errLoop) || !strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("err %v", err)
	}
	n, s, closes := r.counts()
	if n != 0 || s != 0 || closes[9] != 1 || !isZero(priv) {
		t.Fatalf("resolves %d starts %d closes %v", n, s, closes)
	}
	// A LAN endpoint with the LAN in allowed_ips: not a loop on Android
	// (the app's own UDP bypasses its VPN); used, with a log line.
	r.e.networkChanged("192.168.210.20")
	p = profileJSON(t, func(m map[string]any) {
		m["allowed_ips"] = []string{"10.66.66.1/32", "10.66.67.0/24", "192.168.210.0/24"}
		m["endpoints"] = []string{"192.168.210.248:51820"}
	})
	r.answer("192.168.210.248:51820", "192.168.210.248:51820")
	if err := r.e.start(8, p, newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if m := r.state(); m["state"] != stateRunning || m["endpoint"] != "192.168.210.248:51820" {
		t.Fatalf("status %v", m)
	}
	if !strings.Contains(r.logText(), "192.168.210.248 is inside allowed_ips 192.168.210.0/24; kept") {
		t.Fatalf("logs:\n%s", r.logText())
	}
	r.e.stop()
	// One literal outside the routes: allowed (it is the one used).
	p = profileJSON(t, func(m map[string]any) {
		m["endpoints"] = []string{"10.66.66.1:51820", "198.51.100.1:51820"}
	})
	r.answer("10.66.66.1:51820", "10.66.66.1:51820")
	r.answer("198.51.100.1:51820", "198.51.100.1:51820")
	r.e.networkChanged("192.168.1.5")
	if err := r.e.start(10, p, newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if m := r.state(); m["state"] != stateRunning || m["index"] != 2.0 {
		t.Fatalf("status %v", m)
	}
	r.e.stop()
}

func TestSelfCheckRotatesAndRefuses(t *testing.T) {
	r := newRig(t)
	r.e.networkChanged("192.168.1.5")
	p := profileJSON(t, func(m map[string]any) {
		m["allowed_ips"] = []string{"10.66.66.1/32", "172.16.0.0/12"}
		m["endpoints"] = []string{"a.example:51820", "b.example:51820", "c.example:51820"}
	})
	r.answer("a.example:51820", "10.66.67.9:51820")  // the tunnel's own range: skipped
	r.answer("b.example:51820", "172.20.1.1:51820")  // allowed_ips: kept, logged
	r.answer("c.example:51820", "203.0.113.7:51820") // not reached
	if err := r.e.start(11, p, newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.settle()
	m := r.state()
	if m["state"] != stateRunning || m["endpoint"] != "b.example:51820" {
		t.Fatalf("status %v", m)
	}
	if n, _, _ := r.counts(); n != 2 { // replayed, not resolved again
		t.Fatalf("resolves %d", n)
	}
	logs := r.logText()
	if !strings.Contains(logs, "10.66.67.9 is inside 10.66.67.0/24") || !strings.Contains(logs, "172.20.1.1 is inside allowed_ips 172.16.0.0/12; kept") {
		t.Fatalf("logs:\n%s", logs)
	}
	r.e.stop()

	// Every endpoint in the tunnel's own ranges: Start returns (it does
	// not wait for DNS), the attempt fails: fd closed once, core never
	// started, code loop.
	r2 := newRig(t)
	r2.e.networkChanged("192.168.1.5")
	r2.answer("a.example:51820", "10.66.66.1:51820")
	r2.answer("b.example:51820", "10.66.67.5:51820")
	p = profileJSON(t, func(m map[string]any) {
		m["allowed_ips"] = []string{"10.66.66.1/32", "172.16.0.0/12"}
		m["endpoints"] = []string{"a.example:51820", "b.example:51820"}
	})
	if err := r2.e.start(12, p, newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	m = r2.waitState(stateFailed)
	if m["error_code"] != CodeLoop || !strings.Contains(fmt.Sprint(m["error"]), "refusing to start") {
		t.Fatalf("status %v", m)
	}
	r2.settle()
	_, s, closes := r2.counts()
	if s != 0 || closes[12] != 1 || r2.state()["state"] != stateFailed {
		t.Fatalf("starts %d closes %v status %s", s, closes, r2.e.status())
	}
	if !r2.e.s.priv.IsZero() {
		t.Fatal("key not zeroed")
	}
	// Failed: a new Start is allowed.
	r2.answer("a.example:51820", "203.0.113.8:51820")
	if err := r2.e.start(13, p, newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r2.e.stop()
}

func TestPreflightUsesLatestNetworkEvent(t *testing.T) {
	const ep = "vpn.example.com:51820"
	cases := []struct {
		name, first, second, wantState, wantAddr string
		change                                   bool
		wantResolves                             int
	}{
		{"stale loop then usable", "10.66.66.9:51820", "203.0.113.5:51820", stateRunning, "203.0.113.5:51820", true, 2},
		{"stale DNS error then usable", "dns_error", "203.0.113.5:51820", stateRunning, "203.0.113.5:51820", true, 2},
		{"stale usable then new endpoint", "203.0.113.4:51820", "203.0.113.5:51820", stateRunning, "203.0.113.5:51820", true, 2},
		{"loop without event", "10.66.66.9:51820", "203.0.113.5:51820", stateFailed, "", false, 1},
		{"loop after new event", "10.66.66.9:51820", "10.66.67.9:51820", stateFailed, "", true, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			started, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(func() { unblock(); r.e.stop() })
			calls := 0
			r.e.d.resolve = func(ctx context.Context, got string, _ netip.AddrPort) (netip.AddrPort, error) {
				if got != ep {
					return netip.AddrPort{}, fmt.Errorf("unexpected endpoint %q", got)
				}
				calls++ // preflight is serialized; inspect only after settle
				if calls == 1 {
					close(started)
					select {
					case <-release:
						if tc.first == "dns_error" {
							return netip.AddrPort{}, errors.New("temporary DNS failure")
						}
						return netip.MustParseAddrPort(tc.first), nil
					case <-ctx.Done():
						return netip.AddrPort{}, ctx.Err()
					}
				}
				return netip.MustParseAddrPort(tc.second), nil
			}
			if err := r.e.networkChanged("192.0.2.1"); err != nil {
				t.Fatal(err)
			}
			if err := r.e.start(84, profileJSON(t, nil), newKey(t), nil); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("first lookup did not start")
			}
			if tc.change {
				if err := r.e.networkChanged("192.0.2.2"); err != nil {
					t.Fatal(err)
				}
			}
			unblock()
			r.settle()
			m := r.state()
			if m["state"] != tc.wantState || calls != tc.wantResolves {
				t.Fatalf("status %v, resolves %d, want state %s, resolves %d", m, calls, tc.wantState, tc.wantResolves)
			}
			if tc.wantState == stateRunning && m["addr"] != tc.wantAddr {
				t.Fatalf("status %v, want address %s", m, tc.wantAddr)
			}
			_, starts, closes := r.counts()
			if tc.wantState == stateFailed && (m["error_code"] != CodeLoop || starts != 0 || closes[84] != 1) {
				t.Fatalf("unsafe loop result: status %v starts %d closes %v", m, starts, closes)
			}
		})
	}
}

func TestCoreReceivesAcceptedPreflightNetworkRevision(t *testing.T) {
	r := newRig(t)
	t.Cleanup(r.e.stop)
	const ep = "vpn.example.com:51820"
	r.answer(ep, "203.0.113.5:51820")
	type revisions struct{ before, initial, after uint64 }
	got := make(chan revisions, 1)
	startErr := make(chan error, 1)
	r.e.d.start = func(ctx context.Context, cfg tunnel.Config) (core, error) {
		defer cfg.TUN.Close()
		_, before, err := r.e.net.Snapshot()
		if !cfg.RefreshMobileUDP {
			startErr <- errors.New("mobile UDP recovery disabled")
			return nil, errors.New("missing mobile network support")
		}
		if err != nil || cfg.InitialNetRevision == nil {
			startErr <- fmt.Errorf("missing initial revision: %v", err)
			return nil, errors.New("missing initial revision")
		}
		initial := *cfg.InitialNetRevision
		// A physical replacement can keep the same IPv4 address. It occurs
		// after acceptance, but before the core would register its watcher.
		if err := r.e.networkChanged("192.0.2.1"); err != nil {
			startErr <- err
			return nil, err
		}
		_, after, err := r.e.net.Snapshot()
		if err != nil {
			startErr <- err
			return nil, err
		}
		ap, err := cfg.Resolve(ctx, ep)
		if err != nil {
			startErr <- err
			return nil, err
		}
		got <- revisions{before, initial, after}
		return &fakeCore{st: tunnel.State{Index: 1, Count: 1, Endpoint: ep, Addr: ap}}, nil
	}
	if err := r.e.networkChanged("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := r.e.start(87, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.settle()
	select {
	case err := <-startErr:
		t.Fatal(err)
	case rev := <-got:
		if rev.initial != rev.before || rev.after <= rev.initial {
			t.Fatalf("preflight revision not preserved across event: %+v", rev)
		}
	default:
		t.Fatal("core did not receive the preflight revision")
	}
}

func TestPreflightWaitsIfNetworkIsLostDuringLookup(t *testing.T) {
	r := newRig(t)
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(func() { unblock(); r.e.stop() })
	calls := 0
	r.e.d.resolve = func(ctx context.Context, _ string, _ netip.AddrPort) (netip.AddrPort, error) {
		calls++
		if calls == 1 {
			close(started)
			select {
			case <-release:
				return netip.MustParseAddrPort("10.66.66.9:51820"), nil
			case <-ctx.Done():
				return netip.AddrPort{}, ctx.Err()
			}
		}
		return netip.MustParseAddrPort("203.0.113.5:51820"), nil
	}
	if err := r.e.networkChanged("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := r.e.start(86, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("lookup did not start")
	}
	if err := r.e.networkChanged("192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	if err := r.e.networkChanged(""); err != nil {
		t.Fatal(err)
	}
	unblock()
	r.settle()
	if m := r.state(); m["state"] != stateWaiting || m["no_network"] != true || calls != 1 {
		t.Fatalf("status %v, resolves %d", m, calls)
	}
	if err := r.e.networkChanged("192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if m := r.state(); m["state"] != stateRunning || m["addr"] != "203.0.113.5:51820" || calls != 2 {
		t.Fatalf("status %v, resolves %d", m, calls)
	}
}

func TestSelfCheckLiveResolve(t *testing.T) {
	// Later rounds of the core resolve live; the check applies there too.
	r := newRig(t)
	p, err := parseProfile(profileJSON(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	s := &session{prof: p}
	r.answer("vpn.example.com:51820", "10.66.66.77:51820")
	if _, err := r.e.checkedResolve(context.Background(), s, "vpn.example.com:51820"); !errors.Is(err, errLoop) {
		t.Fatalf("err %v", err)
	}
	r.answer("vpn.example.com:51820", "[::ffff:10.66.66.77]:51820")
	if _, err := r.e.checkedResolve(context.Background(), s, "vpn.example.com:51820"); !errors.Is(err, errLoop) {
		t.Fatalf("mapped address: err %v", err)
	}
	r.answer("vpn.example.com:51820", "10.66.68.1:51820")
	if _, err := r.e.checkedResolve(context.Background(), s, "vpn.example.com:51820"); err != nil {
		t.Fatal(err)
	}
	// Inside other allowed_ips: kept, logged.
	p.AllowedIPs = append(p.AllowedIPs, netip.MustParsePrefix("192.168.210.0/24"))
	r.answer("vpn.example.com:51820", "[::ffff:192.168.210.248]:51820")
	if _, err := r.e.checkedResolve(context.Background(), s, "vpn.example.com:51820"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.logText(), "is inside allowed_ips 192.168.210.0/24; kept") {
		t.Fatalf("logs:\n%s", r.logText())
	}
}

func TestStopIdempotent(t *testing.T) {
	r := newRig(t)
	r.e.stop() // nothing started: no-op
	r.e.stop()
	if err := r.e.start(20, profileJSON(t, nil), newKey(t), nil); err != nil { // waits: no network
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); r.e.stop() }()
	}
	wg.Wait()
	r.e.stop()
	_, s, closes := r.counts()
	if closes[20] != 1 || s != 0 || r.state()["state"] != stateStopped {
		t.Fatalf("closes %v starts %d status %s", closes, s, r.e.status())
	}
	if !r.e.s.priv.IsZero() {
		t.Fatal("key not zeroed by Stop")
	}
	// A network event after Stop starts nothing.
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	r.e.networkChanged("192.168.1.5")
	if _, s, _ := r.counts(); s != 0 {
		t.Fatal("started after Stop")
	}
	// Start again after Stop, then Stop twice while running.
	if err := r.e.start(21, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if r.state()["state"] != stateRunning {
		t.Fatal(r.e.status())
	}
	r.e.stop()
	r.e.stop()
	if r.cores[0].closed != 1 {
		t.Fatalf("core closed %d times", r.cores[0].closed)
	}
}

type gatedCloseCore struct {
	core
	entered chan struct{}
	release <-chan struct{}
}

func (c *gatedCloseCore) ListenPort() uint16 { return c.core.ListenPort() }

func (c *gatedCloseCore) Close() {
	close(c.entered)
	<-c.release
	c.core.Close()
}

// Stop must not advertise completion or permit another tunnel while the
// previous TUN/socket is still closing. Every concurrent Stop has the
// same resource-release guarantee as the first caller.
func TestStopWaitsForResourceCleanup(t *testing.T) {
	for _, running := range []bool{false, true} {
		t.Run(fmt.Sprintf("running=%t", running), func(t *testing.T) {
			r := newRig(t)
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			releaseCleanup := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(releaseCleanup)
			if running {
				r.answer("vpn.example.com:51820", "203.0.113.5:51820")
				r.e.networkChanged("192.168.1.5")
			} else {
				closeFD := r.e.d.closeFD
				r.e.d.closeFD = func(fd int) {
					if fd == 70 {
						close(entered)
						<-release
					}
					closeFD(fd)
				}
			}
			p := profileJSON(t, nil)
			if err := r.e.start(70, p, newKey(t), nil); err != nil {
				t.Fatal(err)
			}
			r.settle()
			if running {
				r.e.mu.Lock()
				r.e.s.core = &gatedCloseCore{core: r.e.s.core, entered: entered, release: release}
				r.e.mu.Unlock()
			}
			done := make(chan struct{}, 9)
			go func() { r.e.stop(); done <- struct{}{} }()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("Stop never started releasing resources")
			}
			priv := newKey(t)
			wantCode(t, r.e.start(71, p, priv, nil), CodeRunning)
			if !isZero(priv) {
				t.Fatal("refused restart did not wipe its key")
			}
			if r.state()["state"] == stateStopped {
				t.Fatal("status reports stopped before resources are released")
			}
			for range 8 {
				go func() { r.e.stop(); done <- struct{}{} }()
			}
			select {
			case <-done:
				t.Fatal("Stop returned before resources were released")
			case <-time.After(50 * time.Millisecond):
			}
			releaseCleanup()
			for range 9 {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("Stop did not return after cleanup")
				}
			}
			_, _, closes := r.counts()
			if closes[71] != 1 || r.state()["state"] != stateStopped {
				t.Fatalf("refused fd closes %d status %s", closes[71], r.e.status())
			}
			if running {
				if r.cores[0].closed != 1 || closes[70] != 0 {
					t.Fatalf("core closes %d raw fd closes %d", r.cores[0].closed, closes[70])
				}
			} else if closes[70] != 1 {
				t.Fatalf("raw fd closed %d times", closes[70])
			}
			if err := r.e.start(72, p, newKey(t), nil); err != nil {
				t.Fatalf("restart after cleanup: %v", err)
			}
			r.e.stop()
		})
	}
}

func TestFailedStartWaitsForResourceCleanup(t *testing.T) {
	r := newRig(t)
	r.answer("vpn.example.com:51820", "10.66.67.3:51820")
	r.e.networkChanged("192.168.1.5")
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseCleanup := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseCleanup)
	closeFD := r.e.d.closeFD
	r.e.d.closeFD = func(fd int) {
		if fd == 80 {
			close(entered)
			<-release
		}
		closeFD(fd)
	}
	p := profileJSON(t, nil)
	if err := r.e.start(80, p, newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("failed attempt never began cleanup")
	}
	wantCode(t, r.e.start(81, p, newKey(t), nil), CodeRunning)
	if r.state()["state"] == stateFailed {
		t.Fatal("failure published before resource cleanup")
	}
	releaseCleanup()
	r.settle()
	if r.state()["state"] != stateFailed {
		t.Fatal(r.e.status())
	}
	r.e.networkChanged("")
	if err := r.e.start(82, p, newKey(t), nil); err != nil {
		t.Fatalf("restart after failure cleanup: %v", err)
	}
	r.e.stop()
	_, _, closes := r.counts()
	for _, fd := range []int{80, 81, 82} {
		if closes[fd] != 1 {
			t.Fatalf("fd %d closed %d times", fd, closes[fd])
		}
	}
}

func TestOpenTUNFailureOwnsFD(t *testing.T) {
	r := newRig(t)
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	r.e.networkChanged("192.168.1.5")
	r.e.d.openTUN = func(fd int) (tun.Device, error) {
		r.e.d.closeFD(fd) // the platform owns fd, including on failure
		return nil, errors.New("invalid TUN")
	}
	if err := r.e.start(83, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if m := r.state(); m["state"] != stateFailed || m["error_code"] != CodeTUN {
		t.Fatalf("status %v", m)
	}
	r.e.stop()
	_, _, closes := r.counts()
	if closes[83] != 1 {
		t.Fatalf("platform-owned fd closed %d times", closes[83])
	}
}

func TestStopDuringAttempt(t *testing.T) {
	r := newRig(t)
	r.mu.Lock()
	r.block["vpn.example.com:51820"] = true
	r.mu.Unlock()
	if err := r.e.start(30, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.e.networkChanged("192.168.1.5") // attempt runs in the background and blocks
	r.waitResolve("vpn.example.com:51820")
	r.e.networkChanged("192.168.1.6") // marks "again" only
	r.e.mu.Lock()
	again := r.e.s.again
	r.e.mu.Unlock()
	if !again {
		t.Fatal("network event was not queued during the blocked lookup")
	}
	t0 := time.Now()
	r.e.stop() // cancels and waits for the attempt
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("Stop waited %v for a blocked lookup", d)
	}
	n, s, closes := r.counts()
	if n != 1 || s != 0 || closes[30] != 1 || r.state()["state"] != stateStopped || !r.e.s.priv.IsZero() {
		t.Fatalf("resolves %d starts %d closes %v status %s key_zero=%t", n, s, closes, r.e.status(), r.e.s.priv.IsZero())
	}
}

// TestStartDoesNotBlock: with a network, Start returns while the
// endpoint lookup hangs; Stop cancels it promptly.
func TestStartDoesNotBlock(t *testing.T) {
	r := newRig(t)
	r.mu.Lock()
	r.block["vpn.example.com:51820"] = true
	r.mu.Unlock()
	r.e.networkChanged("192.168.1.5")
	done := make(chan error, 1)
	go func() { done <- r.e.start(31, profileJSON(t, nil), newKey(t), nil) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start blocked on DNS")
	}
	r.waitResolve("vpn.example.com:51820") // the lookup is in flight
	if m := r.state(); m["state"] != stateStarting {
		t.Fatalf("status %v", m)
	}
	// A second Start is refused while the first is in flight.
	wantCode(t, r.e.start(32, profileJSON(t, nil), newKey(t), nil), CodeRunning)
	t0 := time.Now()
	r.e.stop()
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("Stop took %v", d)
	}
	_, s, closes := r.counts()
	if s != 0 || closes[31] != 1 || closes[32] != 1 || r.state()["state"] != stateStopped {
		t.Fatalf("starts %d closes %v status %s", s, closes, r.e.status())
	}
}

// TestErrorCode: codes are distinct, stable and parsed back.
func TestErrorCode(t *testing.T) {
	codes := []string{CodeRunning, CodeFD, CodePriv, CodePSK, CodePSKMismatch, CodeProfile, CodeName, CodeLoop,
		CodeNoEndpoint, CodeTUN, CodeStart, CodeEndpoint, CodeNetwork, CodeClaimInput, CodePinConflict,
		CodePinMismatch, CodeClaim, CodeClaimReply, CodeClaimUnavailable, CodeClaimUncertain,
		CodeClaimGone, CodeClaimThrottled, CodeClaimOldServer}
	seen := map[string]bool{}
	for _, c := range codes {
		if c == "" || seen[c] || strings.ContainsAny(c, "[]: ") {
			t.Fatalf("bad or duplicate code %q", c)
		}
		seen[c] = true
		err := errorf(c, "x %w", errLoop)
		if ErrorCode(err.Error()) != c || !errors.Is(err, errLoop) || !strings.HasPrefix(err.Error(), "lwmobile["+c+"]: x ") {
			t.Fatalf("%q: %v", c, err)
		}
	}
	for _, m := range []string{"", "lwmobile: x", "lwmobile[]: x", "lwmobile[a", "client: claim"} {
		if ErrorCode(m) != "" {
			t.Fatalf("ErrorCode(%q) = %q", m, ErrorCode(m))
		}
	}
	if withCode(CodeStart, errPriv) != errPriv || codeOf(recode(CodeName, errPriv)) != CodeName {
		t.Fatal("withCode / recode")
	}
}

func TestStartWhileRunning(t *testing.T) {
	r := newRig(t)
	if err := r.e.start(40, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	priv, psk := newKey(t), newKey(t)
	err := r.e.start(41, profileJSON(t, func(m map[string]any) { m["preshared_key"] = true }), priv, psk)
	if !errors.Is(err, errRunning) {
		t.Fatalf("err %v", err)
	}
	wantCode(t, err, CodeRunning)
	_, _, closes := r.counts()
	if closes[41] != 1 || closes[40] != 0 || !isZero(priv) || !isZero(psk) {
		t.Fatalf("closes %v", closes)
	}
	r.e.stop()
	if _, _, closes := r.counts(); closes[40] != 1 {
		t.Fatalf("closes %v", closes)
	}
}

func TestStartBadArguments(t *testing.T) {
	psk := newKey(t)
	withPSK := func(m map[string]any) { m["preshared_key"] = true }
	cases := []struct {
		name      string
		fd        int
		prof      string
		priv, psk []byte
		want      string
	}{
		{"no fd", -1, profileJSON(t, nil), newKey(t), nil, CodeFD},
		{"short key", 50, profileJSON(t, nil), make([]byte, 31), nil, CodePriv},
		{"zero key", 51, profileJSON(t, nil), make([]byte, 32), nil, CodePriv},
		{"short psk", 52, profileJSON(t, withPSK), newKey(t), make([]byte, 16), CodePSK},
		{"zero psk", 53, profileJSON(t, withPSK), newKey(t), make([]byte, 32), CodePSK},
		{"psk not in profile", 54, profileJSON(t, nil), newKey(t), append([]byte(nil), psk...), CodePSKMismatch},
		{"psk missing", 55, profileJSON(t, withPSK), newKey(t), nil, CodePSKMismatch},
		{"bad profile", 56, `{"schema":2}`, newKey(t), nil, CodeProfile},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			err := r.e.start(c.fd, c.prof, c.priv, c.psk)
			wantCode(t, err, c.want)
			if !isZero(c.priv) || !isZero(c.psk) {
				t.Fatal("caller arrays not zeroed")
			}
			_, _, closes := r.counts()
			if c.fd >= 0 && closes[c.fd] != 1 || c.fd < 0 && len(closes) != 0 {
				t.Fatalf("closes %v", closes)
			}
			if r.e.s != nil {
				t.Fatal("refused start left a session")
			}
		})
	}
	// With a matching psk the core gets it.
	r := newRig(t)
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	r.e.networkChanged("192.168.1.5")
	if err := r.e.start(57, profileJSON(t, withPSK), newKey(t), psk); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if !r.gotPSK || !r.e.s.psk.IsZero() {
		t.Fatal("psk not passed or not zeroed")
	}
	r.e.stop()
}

func TestStartCoreFailure(t *testing.T) {
	r := newRig(t)
	r.startErr = errors.New("bind failed")
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	r.e.networkChanged("192.168.1.5")
	if err := r.e.start(60, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	r.settle()
	m := r.state()
	if m["state"] != stateFailed || m["error_code"] != CodeStart || !strings.Contains(fmt.Sprint(m["error"]), "bind failed") {
		t.Fatalf("status %v", m)
	}
	if _, _, closes := r.counts(); closes[60] != 0 { // openTUN owned it
		t.Fatalf("closes %v", closes)
	}
	r.e.stop() // after a failure: harmless
}

func TestErrorsDoNotEcho(t *testing.T) {
	link := "https://console.example:8443/claim/" + fakeToken
	r := newRig(t)
	inputs := []string{
		link,
		profileJSON(t, func(m map[string]any) { m["name"] = link }),
		profileJSON(t, func(m map[string]any) { m["endpoints"] = []string{link} }),
		profileJSON(t, func(m map[string]any) { m["device_name"] = link }),
		profileJSON(t, func(m map[string]any) { m["mtu"] = link }),
		profileJSON(t, func(m map[string]any) { m["address"] = fakeToken }),
		profileJSON(t, func(m map[string]any) { m["server_public_key"] = fakeToken }),
		profileJSON(t, func(m map[string]any) { m["x_"+fakeToken] = 1 }),
		`{"name":"` + fakeToken,
		`{"schema":1}` + fakeToken,
	}
	for i, in := range inputs {
		err := r.e.start(70+i, in, newKey(t), nil)
		if err == nil || strings.Contains(err.Error(), fakeToken) {
			t.Fatalf("input %d: err %v", i, err)
		}
		wantCode(t, err, CodeProfile)
	}
	for _, in := range []string{link, "lazywolf://claim?v=1&u=" + link, fakeToken, "1.2.3.4," + fakeToken} {
		err := r.e.networkChanged(in)
		if err == nil || strings.Contains(err.Error(), fakeToken) {
			t.Fatalf("NetworkChanged: err %v", err)
		}
		wantCode(t, err, CodeNetwork)
	}
	for _, c := range [][2]string{
		{link, ""},
		{link + "x", strings.Repeat("ab", 32)},
		{"lazywolf://claim?v=1&u=" + link, ""},
		{"lazywolf://claim?v=1&u=" + link + "&spki=" + strings.Repeat("0", 64), ""},
		{strings.Repeat("ab", 32), link},
	} {
		_, err := resolveClaimInput(c[0], c[1])
		if err == nil || strings.Contains(err.Error(), fakeToken) {
			t.Fatalf("ResolveClaimInput: err %v", err)
		}
		wantCode(t, err, CodeClaimInput)
		psk := make([]byte, 32)
		_, err = claim(context.Background(), c[0], c[1], "home", newKey(t), psk, make([]byte, 32))
		if err == nil || strings.Contains(err.Error(), fakeToken) {
			t.Fatalf("Claim: err %v", err)
		}
		wantCode(t, err, CodeClaimInput)
	}
	info, err := resolveClaimInput(" "+link+" ", strings.Repeat("AB", 32))
	if err != nil || strings.Contains(info, fakeToken) || !strings.Contains(info, `"host":"console.example:8443"`) ||
		!strings.Contains(info, `"pin_short":"abababab"`) || !strings.Contains(info, `"link":"https://console.example:8443/claim/..."`) {
		t.Fatalf("ResolveClaimInput: %s %v", info, err)
	}
	_, err = claim(context.Background(), link, strings.Repeat("ab", 32), link, newKey(t), make([]byte, 32), make([]byte, 32))
	if err == nil || strings.Contains(err.Error(), fakeToken) {
		t.Fatalf("Claim name: err %v", err)
	}
	wantCode(t, err, CodeName)
	// A pin that differs from the one inside a claim code.
	code := "lazywolf://claim?v=1&u=" + link + "&spki=" + strings.Repeat("ab", 32)
	_, err = resolveClaimInput(code, strings.Repeat("cd", 32))
	wantCode(t, err, CodePinConflict)
	r.noTokenInLogs()
}

func TestParseProfile(t *testing.T) {
	p, err := parseProfile(profileJSON(t, func(m map[string]any) {
		m["resolver"] = "223.5.5.5:53"
		m["console_spki_sha256"] = strings.Repeat("0a", 32)
		m["device_id"] = "dev_1"
	}))
	if err != nil {
		t.Fatal(err)
	}
	if p.resolver() != netip.MustParseAddrPort("223.5.5.5:53") || p.ServerPublicKey != serverPub {
		t.Fatalf("%+v", p)
	}
	bad := map[string]func(m map[string]any){
		"unknown field":   func(m map[string]any) { m["forwards"] = []string{} },
		"name":            func(m map[string]any) { m["name"] = "-x" },
		"upper name":      func(m map[string]any) { m["name"] = "Home" },
		"address":         func(m map[string]any) { m["address"] = "10.66.66.3/24" },
		"dns6":            func(m map[string]any) { m["dns"] = []string{"::1"} },
		"mtu":             func(m map[string]any) { m["mtu"] = 9000 },
		"allowed empty":   func(m map[string]any) { m["allowed_ips"] = []string{} },
		"allowed masked":  func(m map[string]any) { m["allowed_ips"] = []string{"10.66.66.1/24"} },
		"keepalive":       func(m map[string]any) { m["persistent_keepalive"] = 70000 },
		"no endpoint":     func(m map[string]any) { m["endpoints"] = []string{} },
		"ipv6 endpoint":   func(m map[string]any) { m["endpoints"] = []string{"[2001:db8::1]:51820"} },
		"dup endpoint":    func(m map[string]any) { m["endpoints"] = []string{"a.example:1", "A.example:1"} },
		"many endpoints":  func(m map[string]any) { m["endpoints"] = strings.Split("a:1,b:1,c:1,d:1,e:1,f:1,g:1,h:1,i:1", ",") },
		"resolver":        func(m map[string]any) { m["resolver"] = "223.5.5.5" },
		"pin":             func(m map[string]any) { m["console_spki_sha256"] = strings.Repeat("0A", 32) },
		"zero server key": func(m map[string]any) { m["server_public_key"] = keys.PublicKey{}.String() },
	}
	for name, mod := range bad {
		if _, err := parseProfile(profileJSON(t, mod)); codeOf(err) != CodeProfile {
			t.Errorf("%s: err %v", name, err)
		}
	}
	if _, err := parseProfile(profileJSON(t, nil) + "{}"); err == nil {
		t.Error("trailing object accepted")
	}
	if _, err := parseProfile(strings.Repeat(" ", maxProfileJSON+1)); err == nil {
		t.Error("oversized accepted")
	}
}

// TestRealCore runs the real tunnel core (wireguard-go device, UDP bind)
// over a channel TUN: Start, status, Stop.
func TestRealCore(t *testing.T) {
	// Reserve an unresponsive UDP endpoint so this test never targets an
	// unrelated service that happens to use a hard-coded loopback port.
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	endpoint := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	var opened, closed int
	var mu sync.Mutex
	channel := tuntest.NewChannelTUN()
	statuses := make(sinkCh, 16)
	e := newEngine(deps{
		openTUN: func(int) (tun.Device, error) {
			mu.Lock()
			opened++
			mu.Unlock()
			return channel.TUN(), nil
		},
		closeFD: func(int) { mu.Lock(); closed++; mu.Unlock() },
		newBind: func() conn.Bind { return &wgnet.UDPBind{Addr: netip.MustParseAddr("127.0.0.1")} }, // loopback only: no firewall prompt
		resolve: func(context.Context, string, netip.AddrPort) (netip.AddrPort, error) {
			return endpoint, nil
		},
		start: startTunnel,
		logf:  t.Logf,
	})
	defer e.stop()
	e.setSink(statuses)
	e.networkChanged("192.168.1.5")
	priv := newKey(t)
	if err := e.start(3, profileJSON(t, nil), priv, nil); err != nil {
		t.Fatal(err)
	}
	settle(e)
	var m map[string]any
	json.Unmarshal([]byte(e.status()), &m)
	if m["state"] != stateRunning || m["addr"] != endpoint.String() || m["index"] != 1.0 {
		t.Fatalf("status %v", m)
	}
	// Real wireguard-go must consume the wrapper's TUN read. The unreachable
	// loopback peer does not answer: these counters measure inner IP bytes read,
	// not successful remote delivery or handshake/keepalive overhead.
	packet := tuntest.Ping(netip.MustParseAddr("10.66.67.1"), netip.MustParseAddr("10.66.66.3"))
	select {
	case channel.Outbound <- packet:
	case <-time.After(2 * time.Second):
		t.Fatal("real core did not read the TUN")
	}
	deadline := time.After(2 * time.Second)
traffic:
	for {
		select {
		case text := <-statuses:
			var got statusJSON
			if err := json.Unmarshal([]byte(text), &got); err != nil {
				t.Fatal(err)
			}
			if got.TxBytes != 0 {
				if got.TxBytes != int64(len(packet)) || got.RxBytes != 0 {
					t.Fatalf("real core traffic %+v", got)
				}
				break traffic
			}
		case <-deadline:
			t.Fatal("real TUN packet did not produce a traffic status event")
		}
	}
	e.stop()
	e.stop()
	json.Unmarshal([]byte(e.status()), &m)
	if m["state"] != stateStopped || m["tx_bytes"] != float64(len(packet)) || m["rx_bytes"] != 0.0 || opened != 1 || closed != 0 {
		t.Fatalf("status %v opened %d closed %d", m, opened, closed)
	}
}

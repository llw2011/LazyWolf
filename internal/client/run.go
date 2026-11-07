package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"lazywolf/internal/lock"
	"lazywolf/internal/tunnel"
	"lazywolf/internal/wgnet"
)

// RunOptions configure a client tunnel.
type RunOptions struct {
	// Extra forwards (-L) opened in addition to the profile's own.
	Extra []Forward
	// AutoForwards are session-only listeners chosen by the OS. Every
	// Listen must be 127.0.0.1:0; persisted forwards and Extra remain strict.
	// Snapshot and ForwardStats expose their actual bound ports.
	AutoForwards []Forward
	// HTTPServices opts selected TCP virtual targets into a loopback HTTP
	// proxy. It maps the browser's local origin to the virtual service origin;
	// it never changes stored profiles or handles HTTPS/TLS interception.
	HTTPServices []netip.AddrPort
	// AllowLAN lets forwards listen on non-loopback IPv4 addresses.
	AllowLAN bool
	// DNS resolves endpoint host names (ip:port); invalid = system resolver.
	DNS netip.AddrPort
	// BindAddr is the local UDP address; invalid = 0.0.0.0 (tests use
	// 127.0.0.1). The port is always ephemeral.
	BindAddr netip.Addr
	// Logf receives log lines (never key material); nil discards them.
	Logf    func(format string, args ...any)
	Verbose bool // also log wireguard-go's verbose lines
	// OnStatus receives coalesced, non-secret state changes outside resource
	// locks. It should return promptly and may call Close. A callback already
	// in progress may finish after Close; consumers should discard stale runs.
	OnStatus func(LiveStatus)

	StatusDelay      time.Duration // status.json coalescing (default 1s)
	DialTimeout      time.Duration // connect through the tunnel (default 10s)
	HalfCloseTimeout time.Duration // idle limit after one side closed (default 2m)
	UDPIdleTimeout   time.Duration // a UDP session without datagrams either way ends (default 60s)
	MaxUDPSessions   int           // live UDP sessions per forward (default 256)

	// Tests only: backoff schedule, network-change debounce, clock.
	backoff     []time.Duration
	netDebounce time.Duration
	clk         tunnel.Clock
}

const (
	defaultDialTimeout = 10 * time.Second
	defaultHalfClose   = 2 * time.Minute
	failLogEvery       = time.Minute
	clientNIC          = tcpip.NICID(1)
)

// Tunnel is a running client: the tunnel core (internal/tunnel: device,
// handshake detection, endpoint choice) over a gVisor netstack, with the
// TCP/UDP loopback forwards dialing through it, IP Helper network
// notifications and status.json as the Windows adapters.
type Tunnel struct {
	opt     RunOptions
	profile *Profile
	self    netip.Addr // own tunnel IP
	hasUDP  bool       // some forward is UDP: the netstack takes UDP too
	started time.Time

	core     atomic.Pointer[tunnel.Tunnel] // set once Start returns; the status timer may read it earlier
	tun      *wgnet.NetTun
	tunGiven bool // tun handed to tunnel.Start, which closes it
	stack    *stack.Stack
	bind     *wgnet.UDPBind

	ctx    context.Context
	cancel context.CancelFunc
	fwds   []*forwarder
	wg     sync.WaitGroup

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool

	status    *statusWriter
	closeOnce sync.Once
	closeErr  error
}

type forwarder struct {
	Forward
	http   bool
	ln     net.Listener // tcp
	udp    *udpRelay    // udp
	active atomic.Int64 // tcp: open connections; udp: live sessions
	total  atomic.Uint64
	failed atomic.Uint64
	// UDP only: datagrams dropped (session cap, oversize, write error)
	// and payload bytes relayed.
	dropped   atomic.Uint64
	bytesUp   atomic.Uint64
	bytesDown atomic.Uint64

	logMu    sync.Mutex
	lastLog  time.Time
	lastDrop time.Time
}

func (o *RunOptions) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// RunForwards returns the forwards a run opens: the profile's, then extra.
// Each is validated against p (allowLAN widens the listen check) and a
// protocol + listen address may appear once.
func (p *Profile) RunForwards(extra []Forward, allowLAN bool) ([]Forward, error) {
	all := append(slices.Clone(p.Forwards), extra...)
	var local []netip.Addr // this PC's addresses, read once if needed
	for i, f := range all {
		if err := p.CheckForward(f, allowLAN); err != nil {
			return nil, err
		}
		if a := f.Listen.Addr(); !a.IsLoopback() {
			if local == nil {
				var err error
				if local, err = localAddrs(); err != nil {
					return nil, fmt.Errorf("client: list local addresses: %v", err)
				}
			}
			if !slices.Contains(local, a) {
				return nil, fmt.Errorf("%w: forward %s: %s is not an address of this PC (-allow-lan needs a specific local interface address)", ErrProfile, f, a)
			}
		}
		if slices.ContainsFunc(all[:i], f.sameListen) {
			return nil, fmt.Errorf("%w: forward: %s %s is used twice", ErrProfile, f.Proto, f.Listen)
		}
	}
	if len(all) > MaxForwards {
		return nil, fmt.Errorf("%w: forward: at most %d forwards", ErrProfile, MaxForwards)
	}
	return all, nil
}

func (p *Profile) runAutoForwards(extra, auto []Forward, allowLAN bool) ([]Forward, error) {
	all, err := p.RunForwards(extra, allowLAN)
	if err != nil {
		return nil, err
	}
	if len(all)+len(auto) > MaxForwards {
		return nil, fmt.Errorf("%w: forward: at most %d forwards", ErrProfile, MaxForwards)
	}
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	for _, f := range auto {
		if f.Listen != loopback {
			return nil, fmt.Errorf("%w: automatic forward must listen on 127.0.0.1:0", ErrProfile)
		}
		check := f
		check.Listen = netip.AddrPortFrom(loopback.Addr(), 1)
		if err := p.CheckForward(check, false); err != nil {
			return nil, err
		}
		all = append(all, f)
	}
	return all, nil
}

// localAddrs lists this PC's interface IPv4 addresses (a variable for tests).
var localAddrs = func() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := []netip.Addr{}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// osNet is the Windows NetSource: IP Helper notifications and the
// interface address list.
type osNet struct{}

func (osNet) Watch(changed func()) (func(), error) { return startNetNotify(changed) }
func (osNet) Addrs() ([]netip.Addr, error)         { return localAddrs() }

// StartTunnel brings the tunnel up for p with keys s, using the first
// endpoint that resolves (from #1), and opens the forwards. Endpoint
// rotation, backoff and re-resolve then follow handshake and network
// events (internal/tunnel). statusDir receives status.json ("" = none).
// The caller zeroes s afterwards; the tunnel keeps no copy outside
// wireguard-go.
func StartTunnel(ctx context.Context, p *Profile, s *Secrets, statusDir string, opt RunOptions) (*Tunnel, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if s.PrivateKey.IsZero() {
		return nil, errors.New("client: no private key")
	}
	if len(p.Endpoints) == 0 {
		return nil, fmt.Errorf("client: profile %s has no endpoint: add one with  client endpoint add -name %s <host:port>", p.Name, p.Name)
	}
	fwds, err := p.runAutoForwards(opt.Extra, opt.AutoForwards, opt.AllowLAN)
	if err != nil {
		return nil, err
	}
	httpTargets, err := checkHTTPServices(fwds, opt.HTTPServices)
	if err != nil {
		return nil, err
	}
	if opt.DialTimeout <= 0 {
		opt.DialTimeout = defaultDialTimeout
	}
	if opt.HalfCloseTimeout <= 0 {
		opt.HalfCloseTimeout = defaultHalfClose
	}
	if opt.StatusDelay <= 0 {
		opt.StatusDelay = DefaultStatusDelay
	}
	if opt.UDPIdleTimeout <= 0 {
		opt.UDPIdleTimeout = UDPIdleTimeout
	}
	if opt.MaxUDPSessions <= 0 {
		opt.MaxUDPSessions = MaxUDPSessions
	}
	if opt.BindAddr.IsValid() && !opt.BindAddr.Is4() {
		return nil, fmt.Errorf("client: bind address must be IPv4 (%w)", ErrIPv6Endpoint)
	}
	t := &Tunnel{
		opt:     opt,
		profile: p,
		self:    p.Address.Addr(),
		started: time.Now().UTC(),
		conns:   map[net.Conn]struct{}{},
		hasUDP:  slices.ContainsFunc(fwds, func(f Forward) bool { return f.Proto == "udp" }),
	}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	// A core status change can arrive before the forward list is complete.
	// Hold delivery until startup has published all listener addresses.
	t.status = &statusWriter{dir: statusDir, delay: opt.StatusDelay, build: t.snapshot, observe: opt.OnStatus, paused: true}
	ok := false
	defer func() {
		if !ok {
			t.Close()
		}
	}()
	if err := t.buildStack(); err != nil {
		return nil, err
	}
	// Client hardening: no OnNewSource (that is the server's roaming
	// hook) and an ephemeral port.
	t.bind = &wgnet.UDPBind{Addr: opt.BindAddr}
	cfg := tunnel.Config{
		PrivateKey:          &s.PrivateKey,
		ServerPublicKey:     p.ServerPublicKey,
		AllowedIPs:          p.AllowedIPs,
		PersistentKeepalive: p.PersistentKeepalive,
		Endpoints:           p.Endpoints,
		Resolve: func(ctx context.Context, ep string) (netip.AddrPort, error) {
			return ResolveEndpoint(ctx, ep, opt.DNS)
		},
		TUN:         t.tun,
		Bind:        t.bind,
		Net:         osNet{},
		Status:      sinkFunc(t.status.changed),
		Logf:        opt.Logf,
		Verbose:     opt.Verbose,
		Clock:       opt.clk,
		Backoff:     opt.backoff,
		NetDebounce: opt.netDebounce,
	}
	if s.HasPSK {
		cfg.PresharedKey = &s.PresharedKey
	}
	t.tunGiven = true
	core, err := tunnel.Start(ctx, cfg)
	if err != nil {
		return nil, err
	}
	t.core.Store(core)
	st := core.State()
	opt.logf("client: profile %s, tunnel address %s, endpoint #%d/%d %s (%s), local UDP port %d",
		p.Name, t.self, st.Index, st.Count, st.Endpoint, st.Addr, t.bind.BoundPort())

	for _, f := range fwds {
		fw := &forwarder{Forward: f, http: f.Proto == "tcp" && httpTargets[f.Target]}
		if f.Proto == "udp" {
			pc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(f.Listen))
			if err != nil {
				return nil, fmt.Errorf("client: forward %s: %w", f, err)
			}
			// Windows: an ICMP port unreachable for a reply to a local
			// sender that has gone must not fail the next read.
			wgnet.TuneUDPSocket(pc)
			fw.udp = newUDPRelay(t, fw, pc)
			fw.Listen = pc.LocalAddr().(*net.UDPAddr).AddrPort()
		} else {
			ln, err := net.Listen("tcp4", f.Listen.String())
			if err != nil {
				return nil, fmt.Errorf("client: forward %s: %w", f, err)
			}
			fw.ln = ln
			fw.Listen = ln.Addr().(*net.TCPAddr).AddrPort()
		}
		t.fwds = append(t.fwds, fw)
		if !f.Listen.Addr().IsLoopback() {
			opt.logf("client: WARNING forward %s listens beyond loopback (-allow-lan): other machines can reach %s", f, f.Target)
		}
		opt.logf("client: forward %s %s -> %s listening", f.Proto, fw.Listen, f.Target)
	}
	for _, fw := range t.fwds {
		t.wg.Add(1)
		if fw.udp != nil {
			go fw.udp.readLoop()
		} else {
			go t.acceptLoop(fw)
		}
	}
	t.status.start()
	ok = true
	return t, nil
}

func (t *Tunnel) buildStack() error {
	transports := []stack.TransportProtocolFactory{tcp.NewProtocol}
	if t.hasUDP {
		transports = append(transports, udp.NewProtocol)
	}
	t.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: transports,
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := t.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fmt.Errorf("client: enable TCP SACK: %v", err)
	}
	t.tun = wgnet.NewNetTun(t.profile.MTU)
	// Only packets for this device's own tunnel IP enter the netstack. No
	// promiscuous mode, no spoofing: the client never answers for other
	// addresses and never sends from one.
	self := t.self
	// Only TCP (and UDP, if a forward is UDP) to our own address reaches
	// the stack (no other protocol is registered; this drops the rest
	// before gVisor parses it).
	hasUDP := t.hasUDP
	t.tun.Accept = func(dst netip.Addr, proto uint8) bool {
		return dst == self && (proto == uint8(tcp.ProtocolNumber) || hasUDP && proto == uint8(udp.ProtocolNumber))
	}
	if err := t.stack.CreateNIC(clientNIC, t.tun.LinkEndpoint()); err != nil {
		return fmt.Errorf("client: create NIC: %v", err)
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(self.As4()).WithPrefix(),
	}
	if err := t.stack.AddProtocolAddress(clientNIC, pa, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("client: add address %s: %v", self, err)
	}
	// Routes only for AllowedIPs: anything else has no route at all.
	var routes []tcpip.Route
	for _, a := range t.profile.AllowedIPs {
		sub, err := tcpip.NewSubnet(tcpip.AddrFrom4(a.Addr().As4()), tcpip.MaskFromBytes(net.CIDRMask(a.Bits(), 32)))
		if err != nil {
			return fmt.Errorf("client: route %s: %v", a, err)
		}
		routes = append(routes, tcpip.Route{Destination: sub, NIC: clientNIC})
	}
	t.stack.SetRouteTable(routes)
	return nil
}

// sinkFunc adapts a function to tunnel.StatusSink.
type sinkFunc func()

func (f sinkFunc) Changed() { f() }

func (t *Tunnel) snapshot() LiveStatus {
	var es tunnel.State
	if c := t.core.Load(); c != nil {
		es = c.State()
	}
	s := LiveStatus{
		Schema:           LiveSchema,
		PID:              os.Getpid(),
		Started:          t.started,
		Endpoint:         es.Endpoint,
		EndpointAddr:     es.Addr.String(),
		EndpointIndex:    es.Index,
		EndpointCount:    es.Count,
		EndpointError:    es.Err,
		BackoffStep:      es.Step,
		NextAttempt:      es.Next,
		NextBackoff:      es.NextWait.String(),
		NoNetwork:        es.NoNetwork,
		Connected:        es.Connected,
		GaveUp:           es.GaveUp,
		LastHandshake:    es.LastHandshake,
		HandshakeRetries: es.Retries,
	}
	if !s.NextAttempt.IsZero() {
		s.NextAttempt = s.NextAttempt.UTC()
	}
	if t.bind != nil {
		s.LocalPort = t.bind.BoundPort()
	}
	s.Forwards = t.ForwardStats()
	return s
}

// Snapshot returns the current non-secret state after StartTunnel succeeds.
// Counters and the core's state are independently synchronized; the returned
// slices belong to the caller.
func (t *Tunnel) Snapshot() LiveStatus {
	s := t.snapshot()
	s.Updated = time.Now().UTC()
	return s
}

// ForwardStats returns the per-forward counters and actual listener addresses.
func (t *Tunnel) ForwardStats() []ForwardStatus {
	out := make([]ForwardStatus, 0, len(t.fwds))
	for _, f := range t.fwds {
		out = append(out, ForwardStatus{
			Proto: f.Proto, Listen: f.Listen.String(), Target: f.Target.String(),
			Active: f.active.Load(), Total: f.total.Load(), Failed: f.failed.Load(),
			Dropped: f.dropped.Load(), BytesUp: f.bytesUp.Load(), BytesDown: f.bytesDown.Load(),
		})
	}
	return out
}

// Connected reports whether a handshake response arrived and no retry
// line followed it.
func (t *Tunnel) Connected() bool { return t.core.Load().Connected() }

// State is the tunnel core's snapshot.
func (t *Tunnel) State() tunnel.State { return t.core.Load().State() }

// LocalPort is the bound UDP port.
func (t *Tunnel) LocalPort() uint16 { return t.bind.BoundPort() }

// ListenAddrs returns the forwards' actual listen addresses (tests use port 0).
func (t *Tunnel) ListenAddrs() []netip.AddrPort {
	var out []netip.AddrPort
	for _, f := range t.fwds {
		if f.udp != nil {
			out = append(out, f.udp.pc.LocalAddr().(*net.UDPAddr).AddrPort())
		} else {
			out = append(out, f.ln.Addr().(*net.TCPAddr).AddrPort())
		}
	}
	return out
}

// track registers c for shutdown; false (c closed) once the tunnel closes.
func (t *Tunnel) track(c net.Conn) bool {
	t.connMu.Lock()
	defer t.connMu.Unlock()
	if t.closed {
		c.Close()
		return false
	}
	t.conns[c] = struct{}{}
	return true
}

func (t *Tunnel) untrack(c net.Conn) {
	t.connMu.Lock()
	delete(t.conns, c)
	t.connMu.Unlock()
	c.Close()
}

func (t *Tunnel) acceptLoop(fw *forwarder) {
	defer t.wg.Done()
	for {
		c, err := fw.ln.Accept()
		if err != nil {
			if t.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			t.opt.logf("client: forward %s: accept: %v", fw.Listen, err)
			return
		}
		if !t.track(c) {
			return
		}
		t.wg.Add(1)
		go t.serve(fw, c)
	}
}

func (t *Tunnel) serve(fw *forwarder, c net.Conn) {
	defer t.wg.Done()
	defer t.untrack(c)
	fw.active.Add(1)
	fw.total.Add(1)
	t.status.changed()
	defer func() {
		fw.active.Add(-1)
		t.status.changed()
	}()
	if fw.http {
		t.serveHTTPForward(fw, c)
		return
	}

	ctx, cancel := context.WithTimeout(t.ctx, t.opt.DialTimeout)
	r, err := gonet.DialContextTCP(ctx, t.stack, tcpip.FullAddress{
		NIC:  clientNIC,
		Addr: tcpip.AddrFrom4(fw.Target.Addr().As4()),
		Port: fw.Target.Port(),
	}, ipv4.ProtocolNumber)
	cancel()
	if err != nil {
		fw.failed.Add(1)
		if t.ctx.Err() == nil {
			fw.logFailure(t.opt.logf, err)
		}
		// Reset the local connection so the application sees a refusal
		// rather than a clean close.
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		return
	}
	if !t.track(r) {
		return
	}
	defer t.untrack(r)
	pipe(c, r, t.opt.HalfCloseTimeout)
}

// logFailure logs at most one connect failure per forward per minute.
func (fw *forwarder) logFailure(logf func(string, ...any), err error) {
	if !fw.rateOK(&fw.lastLog) {
		return
	}
	logf("client: forward %s %s -> %s: cannot reach the target: %v (not granted to this device, service down, or tunnel not connected)", fw.Proto, fw.Listen, fw.Target, err)
}

// rateOK reports whether a log line guarded by *last may go out now (at
// most one per failLogEvery) and records it.
func (fw *forwarder) rateOK(last *time.Time) bool {
	fw.logMu.Lock()
	defer fw.logMu.Unlock()
	now := time.Now()
	if !last.IsZero() && now.Sub(*last) < failLogEvery {
		return false
	}
	*last = now
	return true
}

// pipe copies both ways. When one direction ends its write side is
// half-closed; the other direction then gets an idle deadline of idle,
// re-armed by each read (one-shot deadlines, no polling). Both
// connections are closed on return.
func pipe(a, b net.Conn, idle time.Duration) {
	var half atomic.Bool
	done := make(chan struct{}, 2)
	go copyHalf(b, a, &half, idle, done)
	go copyHalf(a, b, &half, idle, done)
	<-done
	half.Store(true)
	dl := time.Now().Add(idle)
	_ = a.SetDeadline(dl)
	_ = b.SetDeadline(dl)
	<-done
	a.Close()
	b.Close()
}

type closeWriter interface{ CloseWrite() error }

func copyHalf(dst, src net.Conn, half *atomic.Bool, idle time.Duration, done chan<- struct{}) {
	defer func() { done <- struct{}{} }()
	buf := make([]byte, 32<<10)
	for {
		if half.Load() {
			dl := time.Now().Add(idle)
			_ = src.SetDeadline(dl)
			_ = dst.SetDeadline(dl)
		}
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if cw, ok := dst.(closeWriter); ok {
		_ = cw.CloseWrite()
	} else {
		_ = dst.Close()
	}
}

// Close stops the forwards, closes live connections, the tunnel core
// (network notifications, timers, device: UDP socket and TUN) and the
// netstack, and removes status.json. Safe to call twice.
func (t *Tunnel) Close() error {
	t.closeOnce.Do(func() {
		if t.cancel != nil {
			t.cancel()
		}
		for _, f := range t.fwds {
			if f.udp != nil {
				f.udp.close() // socket and sessions; their goroutines are in t.wg
			} else {
				f.ln.Close()
			}
		}
		t.connMu.Lock()
		t.closed = true
		for c := range t.conns {
			c.Close()
		}
		t.connMu.Unlock()
		t.wg.Wait()
		if t.status != nil {
			t.status.close()
		}
		if c := t.core.Load(); c != nil {
			c.Close() // unwatch, timers, then the device: tun and bind
		} else if t.tun != nil && !t.tunGiven {
			t.tun.Close() // a failed tunnel.Start closed it already
		}
		if t.stack != nil {
			t.stack.Close()
			t.stack.Wait()
		}
	})
	return t.closeErr
}

// Run is `client run`: it holds the profile's client.lock for its whole
// lifetime, loads profile.json and secrets.dpapi, starts the tunnel and
// blocks until ctx is cancelled, then shuts down cleanly.
func Run(ctx context.Context, dataDir, name string, opt RunOptions) error {
	dir, err := Dir(dataDir, name)
	if err != nil {
		return err
	}
	if _, err := Load(dataDir, name); err != nil {
		return err
	}
	l, err := lock.Acquire(filepath.Join(dir, LockFile))
	if err != nil {
		if errors.Is(err, lock.ErrHeld) {
			return fmt.Errorf("client: profile %q is already in use by another client run", name)
		}
		return err
	}
	defer l.Release()
	// Read again under the lock (a remove may have run in between).
	p, err := Load(dataDir, name)
	if err != nil {
		return err
	}
	s, err := LoadSecrets(dir)
	if err != nil {
		return err
	}
	t, err := StartTunnel(ctx, p, &s, dir, opt)
	s.Zero()
	if err != nil {
		return err
	}
	opt.logf("client: running (Ctrl+C to stop)")
	<-ctx.Done()
	opt.logf("client: stopping")
	err = t.Close()
	opt.logf("client: stopped")
	return err
}

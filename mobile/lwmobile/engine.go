package lwmobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tunnel"
)

// Session states (Status "state").
const (
	stateStopped  = "stopped"
	stateWaiting  = "waiting_network"
	stateStarting = "starting"
	stateRunning  = "running"
	stateFailed   = "failed"
)

// The fixed errors (unexported: gomobile would make an exported var
// settable from Java; Kotlin matches their codes, see errors.go).
var (
	errRunning = newErr(CodeRunning, "a tunnel is already started: call Stop first")
	errNoFD    = newErr(CodeFD, "no TUN file descriptor")
	errPriv    = newErr(CodePriv, "the private key must be 32 bytes and not all zero")
	errPSK     = newErr(CodePSK, "the preshared key must be empty or 32 bytes and not all zero")
	errPSKUse  = newErr(CodePSKMismatch, "the profile's preshared_key flag and the given preshared key disagree")
)

// core is the running tunnel (*tunnel.Tunnel; a fake in tests).
type core interface {
	State() tunnel.State
	Close()
	ListenPort() uint16
	UpsertMeshPeer(tunnel.MeshPeer) error
	ClearMeshPeerRoute(keys.PublicKey) error
	RemoveMeshPeer(keys.PublicKey) error
	NudgeMeshPeer(keys.PublicKey)
	MeshPeerLive(keys.PublicKey) (time.Time, netip.AddrPort, bool)
	MeshFailure(keys.PublicKey, netip.Addr, time.Time) time.Time
}

// deps are the platform hooks; tests replace them.
type deps struct {
	// Only the isolated memory-TUN lab and its tests can use raw device
	// peers. Never derive this privilege from a profile or catalog.
	meshLab bool
	openTUN func(fd int) (tun.Device, error) // owns fd from the call on
	closeFD func(fd int)
	newBind func() conn.Bind
	resolve func(ctx context.Context, ep string, dns netip.AddrPort) (netip.AddrPort, error)
	start   func(ctx context.Context, cfg tunnel.Config) (core, error)
	logf    func(format string, args ...any)
}

func startTunnel(ctx context.Context, cfg tunnel.Config) (core, error) {
	t, err := tunnel.Start(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return t, nil
}

type sinkFunc func()

func (f sinkFunc) Changed() { f() }

// engine holds the one tunnel session of the process.
type engine struct {
	d   deps
	net *tunnel.PushNet // fed by NetworkChanged; outlives sessions

	mu           sync.Mutex
	s            *session // current or last session
	sink         EventSink
	initialPeers []devicecatalog.Peer // ConfigureMeshPeers before the first Start

	kick     chan struct{} // coalesced status notifications
	sinkOnce sync.Once
}

func newEngine(d deps) *engine {
	return &engine{d: d, net: tunnel.NewPushNet(nil), kick: make(chan struct{}, 1)}
}

// session is one Start. Fields below mu are guarded by engine.mu; the
// keys are only touched by Start, the one running attempt (attempting)
// and, after the attempt is over, by fail or stop.
type session struct {
	ctx           context.Context
	cancel        context.CancelFunc
	prof          *profile
	dns           netip.AddrPort
	fd            int
	guard         SocketGuard // only for an app-owned Unix packet transport
	priv          keys.PrivateKey
	psk           keys.PresharedKey
	hasPSK        bool
	pathForce     string
	relaySecret   [32]byte
	hasRelaySec   bool
	punchToken    [32]byte
	punchHasToken bool
	catalog       *catalogSession // only an explicit enhanced-mode plan enables this
	traffic       *sessionTraffic // survives Stop for this session's final public totals
	mesh          meshController  // belongs to this Start only, guarded by its own mutex
	meshReady     bool            // engine.mu: native core attached, safe to start the stream

	fdOpen                      bool // the raw fd is still ours to close
	state, err                  string
	code                        string // error code of err
	core                        core
	attempting                  bool   // an attempt runs (wg counts it)
	again                       bool   // a network event arrived during the attempt
	attemptNetworkRevision      uint64 // accepted preflight network revision
	attemptNetworkRevisionValid bool
	stopped                     bool          // Stop requested; no more attempts may be started
	closed                      bool          // engine cleanup finished; a new Start is allowed
	stopDone                    chan struct{} // first Stop closes this after releasing resources
	wg                          sync.WaitGroup
}

func (s *session) zeroKeys() {
	s.priv.Zero()
	s.psk.Zero()
	s.relaySecret = [32]byte{}
	s.hasRelaySec = false
}

func (e *engine) notify() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

func (e *engine) setSink(s EventSink) {
	e.mu.Lock()
	e.sink = s
	e.mu.Unlock()
	e.sinkOnce.Do(func() { go e.dispatch() })
	e.notify()
}

// dispatch delivers status changes, one OnStatus at a time. It blocks on
// the kick channel between changes (no timer, no polling).
func (e *engine) dispatch() {
	for range e.kick {
		e.mu.Lock()
		s := e.sink
		e.mu.Unlock()
		if s != nil {
			s.OnStatus(e.status())
		}
	}
}

func (e *engine) start(fd int, profileJSON string, privateKey, psk []byte) error {
	return e.startTransport(fd, profileJSON, privateKey, psk, nil, "", nil)
}

func (e *engine) startTransport(fd int, profileJSON string, privateKey, psk, relaySecret []byte, pathForce string, guard SocketGuard) error {
	s := &session{fd: fd, guard: guard, fdOpen: fd >= 0, stopDone: make(chan struct{}), traffic: newSessionTraffic(e.notify), pathForce: pathForce}
	okPriv := len(privateKey) == keys.Len
	if okPriv {
		copy(s.priv[:], privateKey)
	}
	clear(privateKey)
	okPSK := len(psk) == 0 || len(psk) == keys.Len
	s.hasPSK = len(psk) == keys.Len
	if s.hasPSK {
		copy(s.psk[:], psk)
	}
	clear(psk)
	okRelay := len(relaySecret) == 0 || len(relaySecret) == keys.Len
	s.hasRelaySec = len(relaySecret) == keys.Len
	if s.hasRelaySec {
		copy(s.relaySecret[:], relaySecret)
	}
	clear(relaySecret)
	refuse := func(err error) error {
		s.zeroKeys()
		if s.fdOpen {
			e.d.closeFD(fd)
		}
		e.d.logf("lazywolf: start refused: %v", err)
		return err
	}
	switch {
	case fd < 0:
		return refuse(errNoFD)
	case !okPriv || s.priv.IsZero():
		return refuse(errPriv)
	case !okPSK || s.hasPSK && s.psk.IsZero():
		return refuse(errPSK)
	case !okRelay:
		return refuse(errorf(CodePSK, "relay secret must be empty or 32 bytes"))
	}
	if err := tunnel.ValidatePathForce(pathForce); err != nil {
		return refuse(errorf(CodeProfile, "%v", err))
	}
	p, err := parseProfile(profileJSON)
	if err != nil {
		return refuse(err)
	}
	if p.PresharedKey != s.hasPSK {
		return refuse(errPSKUse)
	}
	if pathForce == tunnel.PathForceRelayTLS {
		if !s.hasRelaySec || p.RelayURL == "" || p.RelaySPKISHA256 == "" {
			return refuse(errorf(CodeProfile, "path-force=relay-tls needs saved relay fields and a 32-byte secret"))
		}
	}
	if err := p.staticLoop(); err != nil {
		return refuse(err)
	}
	s.prof, s.dns = p, p.resolver()
	s.ctx, s.cancel = context.WithCancel(context.Background())

	e.mu.Lock()
	if old := e.s; old != nil && !old.closed {
		e.mu.Unlock()
		s.cancel()
		return refuse(errRunning)
	}
	if e.d.meshLab {
		s.mesh.pending = e.initialPeers
	}
	e.initialPeers = nil
	s.mesh.changed = make(chan struct{}, 1)
	s.mesh.logf = e.d.logf
	s.mesh.self = p.Address.Addr().Unmap()
	s.mesh.physical = e.net
	e.s = s
	s.state = stateWaiting
	addrs, _ := e.net.Addrs()
	run := len(addrs) > 0
	if run {
		s.state, s.attempting = stateStarting, true
		s.wg.Add(1)
	}
	e.mu.Unlock()
	e.notify()
	if !run {
		e.d.logf("lazywolf: profile %s: no network yet, waiting for one", p.Name)
		return nil
	}
	// Start never waits for the network: DNS and the core's start run on
	// their own goroutine and report through the EventSink / Status.
	go e.attempt(s)
	return nil
}

// resolved is one preflight result, replayed to the core's first round.
type resolved struct {
	ep  string
	ap  netip.AddrPort
	err error
}

// checkedResolve resolves ep and applies the self-check.
func (e *engine) checkedResolve(ctx context.Context, s *session, ep string) (netip.AddrPort, error) {
	resolve := e.d.resolve
	if s.guard != nil {
		resolve = guardedResolver(s.guard)
	}
	ap, err := resolve(ctx, ep, s.dns)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if pfx, bad := s.prof.loops(ap.Addr()); bad {
		return netip.AddrPort{}, fmt.Errorf("endpoint %s: %s is inside %s: %w", ep, ap.Addr(), pfx, errLoop)
	}
	if pfx, in := s.prof.inAllowed(ap.Addr()); in {
		// Not a loop on Android: the app is outside its own VPN and
		// protect()s its socket. Worth a line when debugging routes.
		e.d.logf("lazywolf: endpoint %s: %s is inside allowed_ips %s; kept (the app's own UDP bypasses the VPN)", ep, ap.Addr(), pfx)
	}
	return ap, nil
}

// preflight resolves the endpoints from #1 up to the first usable one.
func (e *engine) preflight(s *session) (cache []resolved, ok, allLoop bool, why string) {
	loops := 0
	for i, ep := range s.prof.Endpoints {
		ap, err := e.checkedResolve(s.ctx, s, ep)
		cache = append(cache, resolved{ep, ap, err})
		if err == nil {
			return cache, true, false, ""
		}
		if errors.Is(err, errLoop) {
			loops++
		}
		e.d.logf("lazywolf: endpoint #%d %s: %v", i+1, ep, err)
		if why == "" {
			why = err.Error()
		}
	}
	return cache, false, loops == len(s.prof.Endpoints), why
}

// attempt tries to bring s up, on its own goroutine. The caller set
// s.attempting and wg.Add(1). Without a usable endpoint it leaves s
// waiting for the next network event; a permanent failure ends s (fd
// closed, keys wiped). Results reach the app through notify.
func (e *engine) attempt(s *session) {
	defer s.wg.Done()
	// Force TLS uses the saved relay host:port for DNS preflight; the
	// PathBind rewrite below restores the relay-tls:// marker for IpcSet.
	if s.pathForce == tunnel.PathForceRelayTLS && s.prof.RelayURL != "" {
		s.prof.Endpoints = []string{s.prof.RelayURL}
	}
	var cache []resolved
	var initialNetRevision uint64
	for {
		c, ok, allLoop, why := e.preflight(s)
		e.mu.Lock()
		addrs, _ := e.net.Addrs()
		switch {
		case s.stopped:
			s.attempting = false
			e.mu.Unlock()
			return
		case len(addrs) == 0:
			// Results from a network that disappeared during lookup cannot
			// decide a start or a terminal error. Wait for a new event.
			s.state, s.err, s.code, s.attempting, s.again = stateWaiting, "", "", false, false
			e.mu.Unlock()
			e.notify()
			return
		case s.again:
			// A result obtained on the previous network must not decide
			// success or a permanent loop failure after a newer event.
			s.again = false
			e.mu.Unlock()
			continue
		case ok:
			// Pair the accepted preflight result with this exact network
			// revision; the core can catch events until its watcher is ready.
			_, initialNetRevision, _ = e.net.Snapshot()
			s.attemptNetworkRevision = initialNetRevision
			s.attemptNetworkRevisionValid = true
			cache, s.state, s.err, s.code = c, stateStarting, "", ""
			e.mu.Unlock()
		case allLoop:
			// The terminal decision is made while holding mu. Do not let a
			// later network event mark this completed attempt for retry in
			// the gap before fail obtains the lock to perform cleanup.
			s.attempting = false
			e.mu.Unlock()
			e.fail(s, errorf(CodeLoop, "every endpoint resolves into the tunnel's own range (10.66.66.0/24, 10.66.67.0/24); refusing to start (%s)", why))
			return
		default:
			s.state, s.err, s.code, s.attempting = stateWaiting, newErr(CodeNoEndpoint, "no endpoint usable yet: "+why).Error(), CodeNoEndpoint, false
			e.mu.Unlock()
			e.d.logf("lazywolf: no endpoint usable; waiting for the next network change")
			e.notify()
			return
		}
		break
	}
	e.notify()

	open := e.d.openTUN
	newBind := e.d.newBind
	if s.guard != nil {
		open = func(fd int) (tun.Device, error) { return openPacketTUN(fd, s.prof.MTU) }
		newBind = func() conn.Bind { return &guardedBind{guard: s.guard} }
	}
	dev, err := open(s.fd)
	e.mu.Lock()
	s.fdOpen = false // openTUN owns it now, also on error
	e.mu.Unlock()
	if err != nil {
		e.fail(s, withCode(CodeTUN, err))
		return
	}
	var mu sync.Mutex
	resolve := func(ctx context.Context, ep string) (netip.AddrPort, error) {
		mu.Lock()
		if len(cache) > 0 {
			r := cache[0]
			cache = cache[1:]
			if r.ep == ep {
				mu.Unlock()
				return r.ap, r.err
			}
			cache = nil // out of step: resolve live from here on
		}
		mu.Unlock()
		return e.checkedResolve(ctx, s, ep)
	}
	bind := newBind()
	allowed := s.prof.AllowedIPs
	dev = &countedTUN{Device: dev, traffic: s.traffic}
	if !e.d.meshLab {
		// Also constrain cached profiles if the catalog was unavailable.
		allowed = s.prof.viewerRoutes()
		dev = &viewerTUN{Device: dev, self: s.prof.Address.Addr(), server: s.prof.serverAddr()}
	}
	cfg := tunnel.Config{
		PrivateKey:          &s.priv,
		ServerPublicKey:     s.prof.ServerPublicKey,
		AllowedIPs:          allowed,
		PersistentKeepalive: s.prof.PersistentKeepalive,
		Endpoints:           s.prof.Endpoints,
		Resolve:             resolve,
		TUN:                 dev,
		Bind:                bind,
		Net:                 e.net,
		InitialNetRevision:  &initialNetRevision,
		RefreshMobileUDP:    !e.d.meshLab && (s.pathForce == "" || s.pathForce == tunnel.PathForceDirect),
		Status: sinkFunc(func() {
			s.mesh.notify()
			e.notify()
		}),
		Logf: e.d.logf,
	}
	if s.hasPSK {
		cfg.PresharedKey = &s.psk
	}
	if s.pathForce == tunnel.PathForceRelayTLS {
		sec := s.relaySecret[:]
		if _, err := applyRelayTLSForce(&cfg, bind, s.prof, sec, protectedDial(s.guard)); err != nil {
			e.fail(s, err)
			return
		}
	}
	c, err := e.d.start(s.ctx, cfg) // owns dev from here, closes it on error
	e.mu.Lock()
	// Catalog punch reports need a bearer after Start zeroes the PSK.
	if e.d.meshLab && s.hasPSK && s.prof != nil && s.prof.CatalogVersion == devicecatalog.Version && s.prof.ConsoleOrigin != "" && s.prof.DeviceID != "" {
		if tok, err := devicecatalog.DeriveToken(s.psk, s.prof.ServerPublicKey, s.prof.DeviceID); err == nil {
			s.punchToken = tok
			s.punchHasToken = true
		}
	}
	s.zeroKeys() // the core read them; wireguard-go keeps its own copy
	switch {
	case err != nil && s.stopped:
		s.attempting = false
		e.mu.Unlock()
		return
	case err != nil:
		e.mu.Unlock()
		if errors.Is(err, tunnel.ErrTransientUDPListen) {
			e.fail(s, newErr(CodeStartNetwork, "temporary network unavailable during UDP startup"))
		} else {
			e.fail(s, errorf(CodeStart, "start: %v", err))
		}
		return
	}
	s.core, s.attempting = c, false
	stopped := s.stopped
	if !stopped {
		s.state, s.err, s.code = stateRunning, "", ""
	}
	e.mu.Unlock()
	if stopped {
		return // Stop owns c and waits for this attempt before closing it.
	}
	s.mesh.attach(c)
	go s.mesh.run(s.ctx)
	e.mu.Lock()
	s.meshReady = true
	s.startCatalogLocked(e.d.logf)
	e.mu.Unlock()
	st := c.State()
	e.d.logf("lazywolf: profile %s up, endpoint #%d/%d %s (%s)", s.prof.Name, st.Index, st.Count, st.Endpoint, st.Addr)
	e.notify()
}

// fail ends s after a permanent error: keys wiped, the fd closed if it is
// still ours, state failed. Start may be called again.
func (e *engine) fail(s *session, err error) {
	e.mu.Lock()
	closeFD := s.fdOpen
	s.fdOpen = false
	s.zeroKeys()
	clear(s.punchToken[:])
	s.punchHasToken = false
	s.attempting = false
	e.mu.Unlock()
	s.cancel()
	s.mesh.close()
	s.traffic.close()
	if closeFD {
		e.d.closeFD(s.fd)
	}
	e.mu.Lock()
	if !s.stopped {
		s.guard = nil // release JNI's reference to the worker after failed startup
		s.state, s.err, s.code, s.closed = stateFailed, err.Error(), codeOf(err), true
	}
	e.mu.Unlock()
	e.d.logf("lazywolf: %v", err)
	e.notify()
}

func (e *engine) networkChanged(list string) error {
	// Wake every waiting event stream first: a new network is the retry
	// event for catalog and purpose subscriptions.
	appNetwork.notify()
	if claimuri.LooksLikeClaim(list) {
		return newErr(CodeNetwork, "NetworkChanged: "+claimuri.NotA("an address list"))
	}
	addrs, err := tunnel.ParseAddrList(list)
	if err != nil { // its error quotes the bad item: not repeated
		return newErr(CodeNetwork, "NetworkChanged: not a comma separated list of IP addresses")
	}
	e.mu.Lock()
	// Publish the address snapshot and its pending attempt event as one
	// decision to attempt(). PushNet invokes the core's lightweight
	// network-change callback synchronously; it does not call back here.
	e.net.Set(addrs)
	now, _ := e.net.Addrs()
	s := e.s
	switch {
	case len(now) == 0 || s == nil || s.stopped:
	case s.attempting: // the running attempt resolves once more
		s.again = true
	case s.state == stateWaiting:
		s.state, s.err, s.code, s.attempting, s.again = stateStarting, "", "", true, false
		s.wg.Add(1)
		e.mu.Unlock()
		e.notify()
		go e.attempt(s)
		return nil
	}
	running := s != nil && !s.stopped && s.core != nil
	if running && s.catalog != nil {
		s.catalog.requestReport(s.ctx)
	}
	e.mu.Unlock()
	e.notify()
	if running {
		s.mesh.notify()
	}
	return nil
}

func (e *engine) stop() {
	e.mu.Lock()
	s := e.s
	if s == nil {
		e.initialPeers = nil
		e.mu.Unlock()
		return
	}
	if s.stopped {
		done := s.stopDone
		e.mu.Unlock()
		<-done
		return
	}
	s.stopped = true
	s.closed = false // also serialize Stop after an already failed attempt
	catalog := s.catalog
	s.cancel()
	e.mu.Unlock()
	// Wait for an in-flight attempt. It never waits for the network here:
	// the cancel ends its DNS lookup (endpoint.Resolve and the core's
	// first round take ctx) at once, so what remains is local work
	// (opening the TUN device and the UDP socket), milliseconds.
	s.wg.Wait()
	if catalog != nil {
		catalog.wg.Wait()
	}
	s.mesh.close()
	e.mu.Lock()
	c := s.core
	s.core = nil
	s.catalog = nil
	closeFD := s.fdOpen
	s.fdOpen = false
	s.zeroKeys()
	clear(s.punchToken[:])
	s.punchHasToken = false
	e.mu.Unlock()
	if c != nil {
		c.Close()
	}
	s.traffic.close()
	if closeFD {
		e.d.closeFD(s.fd)
	}
	e.mu.Lock()
	s.guard = nil // no more endpoint/sockets callbacks after core.Close
	s.state, s.err, s.code, s.closed = stateStopped, "", "", true
	close(s.stopDone)
	e.mu.Unlock()
	e.d.logf("lazywolf: stopped")
	e.notify()
}

type statusJSON struct {
	State         string `json:"state"`
	Error         string `json:"error,omitempty"`
	ErrorCode     string `json:"error_code,omitempty"` // see the Code constants
	Profile       string `json:"profile,omitempty"`
	Endpoint      string `json:"endpoint,omitempty"`
	Index         int    `json:"index,omitempty"`
	Count         int    `json:"count,omitempty"`
	Addr          string `json:"addr,omitempty"`
	Connected     bool   `json:"connected"`
	GaveUp        bool   `json:"gave_up"`
	NoNetwork     bool   `json:"no_network"`
	LastHandshake string `json:"last_handshake,omitempty"`
	NextRetry     string `json:"next_retry,omitempty"`
	Retries       int    `json:"retries"`
	RxBytes       int64  `json:"rx_bytes"`
	TxBytes       int64  `json:"tx_bytes"`
	// Revisions contain no addresses. The attempt value is present only for
	// a recognized UDP startup failure, allowing the host to recognize a
	// network event that happened while the native core was starting.
	NetworkRevision        uint64  `json:"network_revision"`
	AttemptNetworkRevision *uint64 `json:"attempt_network_revision,omitempty"`
}

func (e *engine) status() string {
	e.mu.Lock()
	out := statusJSON{State: stateStopped}
	var c core
	var traffic *sessionTraffic
	if s := e.s; s != nil {
		out.State, out.Error, out.ErrorCode, c = s.state, s.err, s.code, s.core
		traffic = s.traffic
		if s.prof != nil {
			out.Profile = s.prof.Name
			out.Count = len(s.prof.Endpoints)
		}
		if s.state == stateFailed && s.code == CodeStartNetwork && s.attemptNetworkRevisionValid {
			revision := s.attemptNetworkRevision
			out.AttemptNetworkRevision = &revision
		}
	}
	addrs, revision, _ := e.net.Snapshot()
	out.NetworkRevision = revision
	out.NoNetwork = len(addrs) == 0
	e.mu.Unlock()
	if traffic != nil {
		out.RxBytes, out.TxBytes = traffic.snapshot()
	}
	if c != nil {
		st := c.State()
		out.Endpoint, out.Index, out.Count = st.Endpoint, st.Index, st.Count
		if st.Addr.IsValid() {
			out.Addr = st.Addr.String()
		}
		if st.Err != "" {
			out.Error, out.ErrorCode = newErr(CodeEndpoint, st.Err).Error(), CodeEndpoint
		}
		out.Connected, out.GaveUp, out.NoNetwork, out.Retries = st.Connected, st.GaveUp, st.NoNetwork, st.Retries
		if !st.LastHandshake.IsZero() {
			out.LastHandshake = st.LastHandshake.UTC().Format(time.RFC3339)
		}
		if !st.Next.IsZero() {
			out.NextRetry = st.Next.UTC().Format(time.RFC3339)
		}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

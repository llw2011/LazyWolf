package lwmobile

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"sync"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

// ConfigureEnhancedPlan validates the current session. A normal phone is
// only an app viewer: even a legacy plan must not install peers, subscribe
// to a device stream or advertise the phone's physical network addresses.
func ConfigureEnhancedPlan(planJSON string) error {
	return std.configureEnhancedPlan(planJSON)
}

func (e *engine) configureEnhancedPlan(raw string) error {
	var plan EnhancedPlan
	if json.Unmarshal([]byte(raw), &plan) != nil || plan.Mode != "enhanced" {
		return newErr(CodeProfile, "expected an enhanced connection plan")
	}
	reply := devicecatalog.Reply{
		Format: devicecatalog.Format, Services: []devicecatalog.Service{},
		ConnectPath: plan.Mode, DeviceCIDR: plan.DeviceCIDR, Peers: plan.Peers,
	}
	prefix, err := devicecatalog.CanonicalAPIPrefix(plan.APIPrefix)
	if err != nil || reply.Validate() != nil {
		return newErr(CodeProfile, "invalid enhanced connection plan")
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.s
	if s == nil || s.stopped || s.closed || s.catalog != nil || !s.hasPSK ||
		s.prof.CatalogVersion != devicecatalog.Version {
		return newErr(CodeProfile, "enhanced plan requires an active device catalog")
	}
	if !e.d.meshLab {
		return nil
	}
	s.catalog = &catalogSession{prefix: prefix, initial: plan.Peers}
	s.startCatalogLocked(e.d.logf)
	return nil
}

type catalogSession struct {
	prefix       string
	initial      []devicecatalog.Peer
	report       chan context.Context
	cancelReport context.CancelFunc
	wg           sync.WaitGroup
}

// ConfigureEnhancedPlan and native startup may finish in either order.
// engine.mu serializes both with Stop. The two workers belong to this
// specific session and drain before its core, guard and token are released.
func (s *session) startCatalogLocked(logf func(string, ...any)) {
	c := s.catalog
	if c == nil || c.report != nil || !s.meshReady || !s.punchHasToken || s.stopped || s.closed {
		return
	}
	pin, err := tlspin.Parse(s.prof.ConsoleSPKISHA256)
	if err != nil || pin.IsZero() {
		return
	}
	retry, release := appNetwork.subscribe()
	stream := devicecatalog.PeerStream{
		Origin: s.prof.ConsoleOrigin, APIPrefix: c.prefix,
		DeviceID: s.prof.DeviceID, Pin: pin, Logf: logf,
		Retry: retry,
	}
	if s.guard != nil {
		stream.DialContext = guardedCatalogDial(s.ctx, s.guard, s.dns)
	}
	c.report = make(chan context.Context, 1)
	c.wg.Add(2)
	go func() {
		defer c.wg.Done()
		defer release()
		s.applyCatalogPeers(c.initial)
		c.initial = nil
		stream.Watch(s.ctx, s.punchToken, s.applyCatalogPeers)
	}()
	go func() {
		defer c.wg.Done()
		for {
			select {
			case <-s.ctx.Done():
				return
			case ctx := <-c.report:
				// Read after dequeue, so coalesced handovers use the latest
				// physical addresses and actual WireGuard listen port.
				eps := s.mesh.punchEndpoints(s.core.ListenPort())
				reportPunchEndpoints(ctx, stream, s.punchToken, eps)
			}
		}
	}()
	c.requestReport(s.ctx)
}

// Only the TCP destination changes. The pinned TLS transport keeps the
// original console hostname for SNI, the Host header and pin verification.
func guardedCatalogDial(owner context.Context, guard SocketGuard, dns netip.AddrPort) func(context.Context, string, string) (net.Conn, error) {
	resolve := guardedResolver(guard)
	// The Android guard permits one lookup at a time. Startup reports and
	// the subscription may start together; neither should lose its lookup.
	var lookup sync.Mutex
	d := net.Dialer{Control: protectControl(guard)}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		// HTTP transports can detach connection attempts from request
		// cancellation. Stop must still interrupt a pending physical lookup.
		if err := owner.Err(); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, tlspin.DialTimeout)
		defer cancel()
		stop := context.AfterFunc(owner, cancel)
		defer stop()
		lookup.Lock()
		addr, err := resolve(ctx, address, dns)
		lookup.Unlock()
		if err != nil {
			return nil, err
		}
		return d.DialContext(ctx, network, addr.String())
	}
}

// engine.mu serializes the producers. Retire both an in-flight request and
// any queued snapshot belonging to a previous network before publishing.
func (c *catalogSession) requestReport(owner context.Context) {
	if c.report == nil {
		return
	}
	if c.cancelReport != nil {
		c.cancelReport()
	}
	select {
	case <-c.report:
	default:
	}
	ctx, cancel := context.WithCancel(owner)
	c.cancelReport = cancel
	c.report <- ctx
}

func (s *session) applyCatalogPeers(peers []devicecatalog.Peer) {
	m := &s.mesh
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.core == nil || s.ctx.Err() != nil {
		return
	}
	m.applyMeshPeersLocked(peers)
}

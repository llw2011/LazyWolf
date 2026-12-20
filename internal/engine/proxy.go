package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"strconv"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"lazywolf/internal/store"
	"lazywolf/internal/wgnet"
)

func netipAddr(a tcpip.Address) netip.Addr {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return ip.Unmap()
}

// target is where an authorized flow goes.
type target struct {
	dial            string // host:port
	local           bool
	strict          bool // login-type service: strict new-flow rate limit
	httpCompat      bool
	devID           string
	devName         string
	svcID           string // "" for DNS
	svcName         string
	grantGeneration uint64
	idle            time.Duration // UDP idle timeout
	// fallback: configured address of a local target, dialed (TCP) when
	// 127.0.0.1 refuses; "" if none.
	fallback string
}

// admit authorizes a new flow and applies the rate limit. ok=false means
// refuse (TCP RST / UDP drop); the reason has been logged (deduplicated).
func (e *Engine) admit(id stack.TransportEndpointID, proto store.Proto) (target, bool) {
	src, dst, port := netipAddr(id.RemoteAddress), netipAddr(id.LocalAddress), id.LocalPort
	s := e.snap.Load()
	if s == nil {
		return target{}, false
	}
	if dst == e.serverIP && port == 53 {
		d := s.devices[src]
		if d == nil || !e.dns.IsValid() {
			if e.logDeny(src, dst, port, proto, "", "DNS: "+denyUnknownSource) {
				var dev string
				reason := AuditReasonUnspecified
				if d != nil {
					dev = d.id
				} else {
					reason = AuditReasonUnknownDevice
				}
				e.emitAudit(AuditEvent{Kind: AuditAccessDenied, DeviceID: dev, Protocol: auditProtocol(proto, false), Reason: reason})
			}
			return target{}, false
		}
		t := target{dial: e.dns.String(), devID: d.id, devName: d.name, svcName: "dns", idle: e.cfg.DNSIdleTimeout}
		if !e.underFlowCap(t) {
			return target{}, false
		}
		// DNS over UDP is counted per datagram in proxyUDP; over TCP per
		// connection here.
		if proto == store.TCP && !e.allowDNSQuery(t) {
			return target{}, false
		}
		return t, true
	}
	dec := s.authorize(src, dst, port, proto)
	if !dec.ok() {
		name := ""
		if dec.dev != nil {
			name = dec.dev.name
		}
		if e.logDeny(src, dst, port, proto, name, dec.reason) {
			var dev, svc string
			if dec.dev != nil {
				dev = dec.dev.id
			}
			if dec.svc != nil {
				svc = dec.svc.id
			}
			e.emitAudit(AuditEvent{Kind: AuditAccessDenied, DeviceID: dev, ServiceID: svc,
				Protocol: auditProtocol(proto, false), Reason: auditDenyReason(dec.reason)})
		}
		return target{}, false
	}
	t := target{dial: dec.svc.dial, local: dec.svc.local, strict: dec.svc.strict, devID: dec.dev.id, devName: dec.dev.name,
		grantGeneration: dec.grantGeneration,
		svcID:           dec.svc.id, svcName: dec.svc.name, idle: e.cfg.UDPIdleTimeout, fallback: dec.svc.fallback, httpCompat: dec.svc.httpCompat}
	if !e.underFlowCap(t) {
		return target{}, false
	}
	// New flows are limited per (device, service) only for login-type
	// services (see Config.RateMax): brute force against a local login
	// is invisible to server-side login protection (dialled via 127.0.0.1), while web-type
	// services legitimately open many short connections.
	if t.strict {
		if ok, tripped := e.allowStrict(t); !ok {
			if tripped {
				e.emitAudit(AuditEvent{Kind: AuditRateLimited, DeviceID: t.devID, ServiceID: t.svcID, Protocol: auditProtocol(proto, t.httpCompat)})
				e.warnings.add(RateWarning{At: time.Now().UTC(), DeviceName: t.devName, ServiceName: t.svcName, Cooldown: e.cfg.RateCooldown})
				e.cfg.logf("engine: WARNING device %q opened more than %d new %s connections to service %q (%s) within %s; refusing new ones for %s",
					t.devName, e.cfg.RateMax, proto, t.svcName, t.dial, e.cfg.RateWindow, e.cfg.RateCooldown)
			}
			return target{}, false
		}
	}
	return t, true
}

// Recheck existence under the limiter lock: Sync publishes the new snapshot
// before pruning, so an admission based on an old snapshot cannot restore a
// deleted pair after the pruning has finished. Keep counters when only a
// grant is removed; restoring that grant must not reset an active cooldown.
func (e *Engine) allowStrict(t target) (ok, tripped bool) {
	return e.rl.allowIf(t.devID, t.svcID, func() bool {
		s := e.snap.Load()
		return s != nil && s.byID[t.devID] != nil && s.serviceIDs[t.svcID]
	})
}

// underFlowCap pre-checks the per-device live-flow cap so a refused TCP
// flow is never dialed; register enforces it exactly.
func (e *Engine) underFlowCap(t target) bool {
	if max := e.cfg.MaxFlowsPerDevice; max > 0 && e.flows.count(t.devID) >= max {
		e.warnFlowCap(t)
		return false
	}
	return true
}

func (e *Engine) warnFlowCap(t target) {
	if e.capWarn.allow(t.devID, time.Now()) {
		e.emitAudit(AuditEvent{Kind: AuditFlowLimited, DeviceID: t.devID, ServiceID: t.svcID})
		e.cfg.logf("engine: WARNING device %q has %d live flows (cap); refusing new ones until some close",
			t.devName, e.cfg.MaxFlowsPerDevice)
	}
}

// allowDNSQuery counts one DNS query of t's device against the DNS limit.
func (e *Engine) allowDNSQuery(t target) bool {
	ok, tripped := e.dnsRL.allowIf(t.devID, "", func() bool {
		s := e.snap.Load()
		return s != nil && s.byID[t.devID] != nil
	})
	if tripped {
		e.emitAudit(AuditEvent{Kind: AuditDNSRateLimited, DeviceID: t.devID})
		e.cfg.logf("engine: WARNING device %q sent more than %d DNS queries within %s; dropping its queries for %s",
			t.devName, e.cfg.DNSRateMax, e.cfg.DNSRateWindow, e.cfg.DNSRateCooldown)
	}
	return ok
}

// dialTCP dials t. For a local target whose 127.0.0.1 dial is refused and
// which has a configured address of its own (e.g. a service bound only to
// this host's LAN IP), it falls back to that address, logs that once per
// service, and dials it first from then on (until the next Sync). It
// returns the address actually used.

// dialDeviceTCP dials an active device through the WireGuard netstack when
// the service target is that device's tunnel address (device-hosted port).
func (e *Engine) dialDeviceTCP(ctx context.Context, dial string) (net.Conn, bool, error) {
	host, portStr, err := net.SplitHostPort(dial)
	if err != nil {
		return nil, false, nil
	}
	ip := store.TargetIP(host)
	if !e.cfg.DeviceCIDR.Contains(ip) {
		return nil, false, nil
	}
	s := e.snap.Load()
	if ip == e.serverIP || e.currentConnectPath() != store.ConnectPathEnhanced || s == nil || s.devices[ip] == nil {
		return nil, true, errors.New("engine: device target unavailable")
	}
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || !store.IsBridgePort(uint16(port64)) {
		return nil, true, errors.New("engine: device port unavailable")
	}
	if e.stack == nil {
		return nil, true, fmt.Errorf("engine: not running")
	}
	c, err := gonet.DialContextTCP(ctx, e.stack, tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4(ip.As4()),
		Port: uint16(port64),
	}, ipv4.ProtocolNumber)
	return c, true, err
}

func (e *Engine) dialTCP(t target) (net.Conn, string, error) {
	return e.dialTCPContext(e.ctx, t)
}

func (e *Engine) dialTCPContext(ctx context.Context, t target) (net.Conn, string, error) {
	if c, ok, err := e.dialDeviceTCP(ctx, t.dial); ok {
		return c, "tunnel:" + t.dial, err
	}
	d := net.Dialer{Timeout: e.cfg.DialTimeout, KeepAlive: e.cfg.TCPKeepAlive}
	dial := func(addr string) (net.Conn, error) {
		if e.cfg.dialHook != nil {
			return e.cfg.dialHook(ctx, addr)
		}
		return d.DialContext(ctx, "tcp", addr)
	}
	if t.fallback == "" {
		c, err := dial(t.dial)
		return c, t.dial, err
	}
	key := t.svcID + ">" + t.fallback
	if _, ok := e.preferFallback.Load(key); ok {
		c, err := dial(t.fallback)
		if err == nil || !connRefused(err) {
			return c, t.fallback, err
		}
		e.preferFallback.Delete(key) // moved back to loopback?
		c, err = dial(t.dial)
		return c, t.dial, err
	}
	c, err := dial(t.dial)
	if err == nil || !connRefused(err) {
		return c, t.dial, err
	}
	c, ferr := dial(t.fallback)
	if ferr != nil {
		return nil, t.dial, fmt.Errorf("%w; configured address %s: %v", err, t.fallback, ferr)
	}
	e.preferFallback.Store(key, struct{}{})
	if _, logged := e.fallbackLogged.LoadOrStore(key, struct{}{}); !logged {
		e.cfg.logf("engine: service %q: nothing listens on %s, using its configured address %s",
			t.svcName, t.dial, t.fallback)
	}
	return c, t.fallback, nil
}

func (e *Engine) logDeny(src, dst netip.Addr, port uint16, proto store.Proto, dev, reason string) bool {
	key := fmt.Sprintf("%s>%s:%d/%s", src, dst, port, proto)
	if reason == denyNoAddress {
		// One line per (source, unused address, proto) per interval, not
		// per port: a port scan of an empty address stays one line.
		key = fmt.Sprintf("%s>%s/%s", src, dst, proto)
	}
	if !e.denyLog.allow(key, time.Now()) {
		return false
	}
	who := src.String()
	if dev != "" {
		who = fmt.Sprintf("%q (%s)", dev, src)
	}
	e.cfg.logf("engine: denied %s %s -> %s:%d: %s", proto, who, dst, port, reason)
	return true
}

func (e *Engine) newFlow(id stack.TransportEndpointID, proto store.Proto, t target, closeFn func()) *flow {
	return &flow{
		dev: t.devID, devName: t.devName, svc: t.svcID, svcName: t.svcName, dial: t.dial, proto: proto, httpCompat: t.httpCompat,
		grantGeneration: t.grantGeneration,
		src:             netipAddr(id.RemoteAddress), dst: netipAddr(id.LocalAddress), port: id.LocalPort,
		start: time.Now(), closeFn: closeFn,
	}
}

// register adds f to the flow table and re-checks it against the latest
// snapshot: a Sync that ran between admit and register has either seen f
// in the table or published a snapshot this check sees.
func (e *Engine) register(f *flow) bool {
	if res := e.flows.add(f, e.cfg.MaxFlowsPerDevice); res != added {
		if res == addFull {
			e.warnFlowCap(target{devID: f.dev, devName: f.devName})
		}
		f.kill()
		return false
	}
	if s := e.snap.Load(); !f.stillAllowed(s) {
		e.emitAudit(AuditEvent{Kind: AuditAccessDenied, DeviceID: f.dev, ServiceID: f.svc,
			Protocol: auditProtocol(f.proto, f.httpCompat), Reason: AuditReasonPolicyChanged})
		f.kill()
		e.flows.remove(f)
		return false
	}
	return true
}

// handleTCP runs in its own goroutine per SYN (gVisor forwarder).
func (e *Engine) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	t, ok := e.admit(id, store.TCP)
	if !ok {
		r.Complete(true) // RST
		return
	}
	if t.httpCompat {
		e.handleHTTP(r, t)
		return
	}
	c, via, err := e.dialTCP(t)
	if err != nil {
		if e.ctx.Err() == nil {
			e.emitAudit(AuditEvent{Kind: AuditDialFailed, DeviceID: t.devID, ServiceID: t.svcID, Protocol: AuditTCP})
		}
		e.cfg.logf("engine: %q -> %q: dial %s failed: %v", t.devName, t.svcName, via, err)
		r.Complete(true)
		return
	}
	// dialTCP may return a host *net.TCPConn or a gonet.TCPConn when the
	// service target is another device tunnel address.
	o, ok := c.(halfCloser)
	if !ok {
		c.Close()
		r.Complete(true)
		return
	}
	out := o
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		out.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	e.setTCPKeepAlive(ep)
	in := gonet.NewTCPConn(&wq, ep)
	f := e.newFlow(id, store.TCP, t, func() {
		ep.Abort() // RST towards the client
		out.Close()
	})
	if !e.register(f) {
		in.Close()
		return
	}
	defer e.flows.remove(f)
	if t.svcID != "" {
		e.cfg.logf("engine: open tcp %q %s -> %q via %s", t.devName, f.src, t.svcName, via)
	}
	up, down := splice(in, out, e.cfg.HalfCloseTimeout)
	in.Close()
	out.Close()
	e.emitFlowEnd(f, up, down)
	if t.svcID != "" {
		e.cfg.logf("engine: close tcp %q -> %q after %s, %d B up / %d B down%s",
			t.devName, t.svcName, time.Since(f.start).Round(time.Millisecond), up, down, killedNote(f))
	}
}

// setTCPKeepAlive bounds dead tunnel peers even while an application request
// or upgraded stream is active. Both TCP proxy modes use these same settings;
// the target-side socket receives KeepAlive through dialTCPContext.
func (e *Engine) setTCPKeepAlive(ep tcpip.Endpoint) {
	if e.cfg.TCPKeepAlive > 0 {
		ep.SocketOptions().SetKeepAlive(true)
		idle := tcpip.KeepaliveIdleOption(e.cfg.TCPKeepAlive)
		intv := tcpip.KeepaliveIntervalOption(e.cfg.TCPKeepAlive)
		_ = ep.SetSockOpt(&idle)
		_ = ep.SetSockOpt(&intv)
	}
}

func killedNote(f *flow) string {
	if f.killed.Load() {
		return " (closed by LazyWolf)"
	}
	return ""
}

type halfCloser interface {
	net.Conn
	CloseWrite() error
}

// splice copies both ways until both directions finish. When one side
// half-closes (EOF), the other side's write half is closed and the
// remaining direction gets an idle timeout; any error closes both.
func splice(a, b halfCloser, halfIdle time.Duration) (aToB, bToA int64) {
	var half atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src halfCloser, n *int64, other halfCloser) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			if half.Load() {
				_ = src.SetReadDeadline(time.Now().Add(halfIdle))
			}
			r, err := src.Read(buf)
			if r > 0 {
				w, werr := dst.Write(buf[:r])
				*n += int64(w)
				if werr != nil {
					a.Close()
					b.Close()
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = dst.CloseWrite()
					if half.Swap(true) {
						return // both directions done
					}
					// Wake the other direction's pending read so it
					// starts using the idle deadline.
					_ = other.SetReadDeadline(time.Now().Add(halfIdle))
					return
				}
				a.Close()
				b.Close()
				return
			}
		}
	}
	go cp(b, a, &aToB, b)
	go cp(a, b, &bToA, a)
	wg.Wait()
	return aToB, bToA
}

// handleUDP runs synchronously in the netstack's packet path for the
// first packet of a new association, so it only authorizes and creates
// the endpoint; the proxying runs in its own goroutine.
func (e *Engine) handleUDP(r *udp.ForwarderRequest) {
	id := r.ID()
	t, ok := e.admit(id, store.UDP)
	if !ok {
		return // drop
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		return
	}
	in := gonet.NewUDPConn(&wq, ep)
	go e.proxyUDP(id, t, in)
}

func (e *Engine) proxyUDP(id stack.TransportEndpointID, t target, in *gonet.UDPConn) {
	var d net.Dialer
	out, err := d.DialContext(e.ctx, "udp", t.dial)
	if err != nil {
		if e.ctx.Err() == nil {
			e.emitAudit(AuditEvent{Kind: AuditDialFailed, DeviceID: t.devID, ServiceID: t.svcID, Protocol: AuditUDP})
		}
		e.cfg.logf("engine: %q -> %q: dial udp %s failed: %v", t.devName, t.svcName, t.dial, err)
		in.Close()
		return
	}
	// Windows: an ICMP port unreachable from the target must not turn
	// into WSAECONNRESET on the next read and end the association.
	if uc, ok := out.(*net.UDPConn); ok {
		wgnet.TuneUDPSocket(uc)
	}
	f := e.newFlow(id, store.UDP, t, func() {
		in.Close()
		out.Close()
	})
	if !e.register(f) {
		return
	}
	defer e.flows.remove(f)
	idle := time.AfterFunc(t.idle, func() { f.killAs(AuditReasonIdle) })
	defer idle.Stop()

	var wg sync.WaitGroup
	wg.Add(2)
	var up, down int64
	pump := func(dst io.Writer, src io.Reader, n *int64, query bool) {
		defer wg.Done()
		defer f.kill()
		buf := make([]byte, 64<<10)
		for {
			r, err := src.Read(buf)
			if err != nil {
				// Transient: an earlier ICMP error from the target (or an
				// oversized datagram); the socket is still usable.
				if errors.Is(err, os.ErrDeadlineExceeded) || wgnet.TransientUDPError(err) {
					continue
				}
				return
			}
			if query && !e.allowDNSQuery(t) {
				continue // dropped; does not keep the association alive
			}
			idle.Reset(t.idle)
			if _, err := dst.Write(buf[:r]); err != nil {
				var ne net.Error
				if errors.As(err, &ne) && !errors.Is(err, net.ErrClosed) {
					continue // e.g. ICMP unreachable from the target; keep the flow
				}
				return
			}
			*n += int64(r)
		}
	}
	go pump(out, in, &up, t.svcID == "")
	go pump(in, out, &down, false)
	wg.Wait()
	e.emitFlowEnd(f, up, down)
	if t.svcID != "" {
		e.cfg.logf("engine: udp %q -> %q via %s ended after %s, %d B up / %d B down%s",
			t.devName, t.svcName, t.dial, time.Since(f.start).Round(time.Millisecond), up, down, killedNote(f))
	}
}

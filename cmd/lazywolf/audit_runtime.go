package main

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/engine"
)

// auditWriter is only used by the worker. Disk I/O never runs on the paths
// that serve requests, forward packets, or apply revocations.
type auditWriter interface {
	WriteAudit(audit.AuditEvent) error
	WriteConnection(audit.ConnectionEvent) error
	Close() error
}

type auditRuntime struct {
	control        chan audit.AuditEvent
	critical       chan audit.AuditEvent
	flows          chan engine.AuditEvent
	stop           chan struct{}
	done           chan struct{}
	once           sync.Once
	closing        atomic.Bool
	failed         atomic.Bool
	dropped        atomic.Uint64
	firstDroppedAt atomic.Int64
	lastDroppedAt  atomic.Int64
	writer         auditWriter
}

func newAuditRuntime(w auditWriter) *auditRuntime {
	a := &auditRuntime{control: make(chan audit.AuditEvent, 256), critical: make(chan audit.AuditEvent, 256), flows: make(chan engine.AuditEvent, 1024), stop: make(chan struct{}), done: make(chan struct{}), writer: w}
	if w == nil {
		a.failed.Store(true)
	}
	go a.run()
	return a
}

func (a *auditRuntime) emit(e audit.AuditEvent) {
	if a.closing.Load() {
		a.noteDrop()
		return
	}
	queue := a.control
	if e.Outcome == audit.OutcomeSuccess || e.Outcome == audit.OutcomeUncertain {
		queue = a.critical
	}
	select {
	case queue <- e:
	default:
		a.noteDrop()
	}
}

// Inputs are never closed: callbacks already unwinding after shutdown must
// not panic. The shutdown sequence first stops console and engine producers.
func (a *auditRuntime) close() {
	a.once.Do(func() { a.closing.Store(true); close(a.stop) })
	<-a.done
}

func (a *auditRuntime) run() {
	defer close(a.done)
	for {
		// Committed and uncertain operations retain a separate bounded queue
		// so unauthenticated failures cannot displace them.
		select {
		case e := <-a.critical:
			a.writeControl(e)
			continue
		default:
		}
		select {
		case e := <-a.critical:
			a.writeControl(e)
		case e := <-a.control:
			a.writeControl(e)
		case e := <-a.flows:
			a.writeFlow(e)
		case <-a.stop:
			// Registered flows have ended. Drain the queues; callbacks that
			// were never registered may still complete later during shutdown.
			for {
				select {
				case e := <-a.critical:
					a.writeControl(e)
				case e := <-a.control:
					a.writeControl(e)
				case e := <-a.flows:
					a.writeFlow(e)
				default:
					if a.writer != nil && a.writer.Close() != nil {
						a.failed.Store(true)
					}
					return
				}
			}
		}
	}
}

func (a *auditRuntime) writeControl(e audit.AuditEvent) {
	if a.writer == nil || a.failed.Load() {
		a.noteDrop()
		return
	}
	if err := a.writer.WriteAudit(e); err != nil {
		if !errors.Is(err, audit.ErrInvalid) {
			a.failed.Store(true)
		}
		a.noteDrop()
	}
}

func (a *auditRuntime) writeFlow(e engine.AuditEvent) {
	if a.writer == nil || a.failed.Load() {
		a.noteDrop()
		return
	}
	if e.Kind != engine.AuditFlowEnded {
		action := audit.Action("")
		switch e.Kind {
		case engine.AuditAccessDenied:
			action = audit.ActionAccessDenied
		case engine.AuditRateLimited:
			action = audit.ActionRateLimit
		case engine.AuditDialFailed:
			action = audit.ActionDialFailed
		case engine.AuditFlowLimited:
			action = audit.ActionFlowLimit
		case engine.AuditDNSRateLimited:
			action = audit.ActionDNSRateLimit
		}
		outcome := audit.OutcomeDenied
		if e.Kind == engine.AuditDialFailed {
			outcome = audit.OutcomeFailure
		}
		var protocol audit.Protocol
		switch e.Protocol {
		case engine.AuditTCP:
			protocol = audit.ProtocolTCP
		case engine.AuditUDP:
			protocol = audit.ProtocolUDP
		case engine.AuditHTTP:
			protocol = audit.ProtocolHTTP
		}
		var reason audit.AuditReason
		switch e.Reason {
		case engine.AuditReasonUnknownDevice:
			reason = audit.AuditReasonUnknownDevice
		case engine.AuditReasonNoAddress:
			reason = audit.AuditReasonNoAddress
		case engine.AuditReasonNoService:
			reason = audit.AuditReasonNoService
		case engine.AuditReasonNotGranted:
			reason = audit.AuditReasonNotGranted
		case engine.AuditReasonPolicyChanged:
			reason = audit.AuditReasonPolicyChanged
		}
		a.writeControl(audit.AuditEvent{Time: e.At, Actor: audit.ActorEngine, Action: action, Outcome: outcome, DeviceID: e.DeviceID, ServiceID: e.ServiceID, Protocol: protocol, Reason: reason})
		return
	}
	if e.BytesUp < 0 || e.BytesDown < 0 || e.Duration < 0 {
		a.noteDrop()
		return
	}
	p := audit.Protocol("")
	switch e.Protocol {
	case engine.AuditTCP:
		p = audit.ProtocolTCP
	case engine.AuditUDP:
		p = audit.ProtocolUDP
	case engine.AuditHTTP:
		p = audit.ProtocolHTTP
	}
	if e.ServiceID == "" && (p == audit.ProtocolTCP || p == audit.ProtocolUDP) {
		p = audit.ProtocolDNS
	}
	reason := audit.ReasonUnspecified
	switch e.Reason {
	case engine.AuditReasonPolicyChanged:
		reason = audit.ReasonPolicyChanged
	case engine.AuditReasonShutdown:
		reason = audit.ReasonShutdown
	case engine.AuditReasonIdle:
		reason = audit.ReasonIdle
	}
	c := audit.ConnectionEvent{Time: e.At, DeviceID: e.DeviceID, ServiceID: e.ServiceID, Protocol: p, Reason: reason, BytesUp: uint64(e.BytesUp), BytesDown: uint64(e.BytesDown), DurationMillis: uint64(e.Duration / time.Millisecond)}
	if err := a.writer.WriteConnection(c); err != nil {
		if !errors.Is(err, audit.ErrInvalid) {
			a.failed.Store(true)
		}
		a.noteDrop()
	}
}

func (a *auditRuntime) noteDrop() {
	a.dropped.Add(1)
	now := time.Now().UTC().UnixNano()
	a.firstDroppedAt.CompareAndSwap(0, now)
	for {
		prev := a.lastDroppedAt.Load()
		if prev >= now || a.lastDroppedAt.CompareAndSwap(prev, now) {
			return
		}
	}
}

func (a *auditRuntime) droppedRange() (first, last *time.Time) {
	if v := a.firstDroppedAt.Load(); v != 0 {
		t := time.Unix(0, v).UTC()
		first = &t
	}
	if v := a.lastDroppedAt.Load(); v != 0 {
		t := time.Unix(0, v).UTC()
		last = &t
	}
	return first, last
}

var errAuditUnread = errors.New("audit log unread")

func mergeDropTimes(times ...*time.Time) (first, last *time.Time) {
	for _, t := range times {
		if t == nil || t.IsZero() {
			continue
		}
		u := t.UTC()
		if first == nil || u.Before(*first) {
			cp := u
			first = &cp
		}
		if last == nil || u.After(*last) {
			cp := u
			last = &cp
		}
	}
	return first, last
}

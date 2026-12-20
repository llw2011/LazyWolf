package engine

import (
	"strings"
	"time"

	"lazywolf/internal/store"
)

// AuditEventKind identifies a fixed event category; it contains no free text.
type AuditEventKind uint8

const (
	AuditFlowEnded AuditEventKind = iota + 1
	AuditAccessDenied
	AuditRateLimited
	AuditDialFailed
	AuditFlowLimited
	AuditDNSRateLimited
)

type AuditProtocol uint8

const (
	AuditProtocolUnspecified AuditProtocol = iota
	AuditTCP
	AuditUDP
	AuditHTTP
)

// AuditReason identifies only causes known by the engine. A policy change can
// be a grant or device revocation, service removal or retargeting; it is not
// attributed to a more specific cause. A regular end does not imply success.
type AuditReason uint8

const (
	AuditReasonUnspecified AuditReason = iota
	AuditReasonUnknownDevice
	AuditReasonNoAddress
	AuditReasonNoService
	AuditReasonNotGranted
	AuditReasonPolicyChanged
	AuditReasonShutdown
	AuditReasonIdle
)

// AuditEvent contains only bounded IDs, fixed enums and counters. It never
// carries a name, remote address, request, payload, key, token or raw error.
// A DNS flow has no service ID; unknown/invalid IDs are empty, never echoed.
type AuditEvent struct {
	Kind      AuditEventKind
	At        time.Time
	DeviceID  string
	ServiceID string
	Protocol  AuditProtocol
	Reason    AuditReason
	BytesUp   int64
	BytesDown int64
	Duration  time.Duration
}

func auditID(id, prefix string) string {
	if len(id) != len(prefix)+16 || !strings.HasPrefix(id, prefix) {
		return ""
	}
	for _, c := range id[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return id
}

func auditProtocol(proto store.Proto, httpCompat bool) AuditProtocol {
	if httpCompat {
		return AuditHTTP
	}
	if proto == store.UDP {
		return AuditUDP
	}
	if proto == store.TCP {
		return AuditTCP
	}
	return AuditProtocolUnspecified
}

func auditDenyReason(reason string) AuditReason {
	switch reason {
	case denyUnknownSource:
		return AuditReasonUnknownDevice
	case denyNoAddress:
		return AuditReasonNoAddress
	case denyNoService:
		return AuditReasonNoService
	case denyNotGranted:
		return AuditReasonNotGranted
	default:
		return AuditReasonUnspecified
	}
}

// emitAudit never waits for the consumer, including on packet and revoke
// paths. The consumer must not close the channel: forwarding callbacks may
// still be unwinding after shutdown. Use a separate stop signal instead. A
// full/unready queue drops the event and increments AuditDropped.
func (e *Engine) emitAudit(event AuditEvent) {
	if e.cfg.AuditEvents == nil {
		return
	}
	dev, svc := auditID(event.DeviceID, "dev_"), auditID(event.ServiceID, "svc_")
	invalid := event.DeviceID != "" && dev == "" || event.ServiceID != "" && svc == "" || event.Kind == AuditFlowEnded && dev == ""
	if invalid {
		e.auditInvalidIDs.Add(1)
		// Never publish an unidentifiable flow as if it were a valid record.
		// Noncanonical old IDs need migration; their contents are not logged.
		if event.Kind == AuditFlowEnded {
			return
		}
	}
	event.DeviceID, event.ServiceID = dev, svc
	event.At = time.Now().UTC()
	select {
	case e.cfg.AuditEvents <- event:
	default:
		e.noteAuditDrop()
	}
}

func (e *Engine) noteAuditDrop() {
	e.auditDropped.Add(1)
	now := time.Now().UTC().UnixNano()
	e.auditFirstDrop.CompareAndSwap(0, now)
	for {
		prev := e.auditLastDrop.Load()
		if prev >= now || e.auditLastDrop.CompareAndSwap(prev, now) {
			return
		}
	}
}

// AuditDropped is the cumulative count of events discarded because the
// configured receiver was not ready. It is zero when auditing is disabled.
func (e *Engine) AuditDropped() uint64 { return e.auditDropped.Load() }

// AuditDroppedRange is the first and last time this process discarded an
// engine audit event. Either pointer may be nil when no event was dropped.
func (e *Engine) AuditDroppedRange() (first, last *time.Time) {
	if v := e.auditFirstDrop.Load(); v != 0 {
		t := time.Unix(0, v).UTC()
		first = &t
	}
	if v := e.auditLastDrop.Load(); v != 0 {
		t := time.Unix(0, v).UTC()
		last = &t
	}
	return first, last
}

// AuditInvalidIDs counts events containing noncanonical identifiers, once per
// event. Invalid identifiers are redacted. Flow events with an invalid or
// absent device ID or an invalid service ID are omitted, not misattributed.
func (e *Engine) AuditInvalidIDs() uint64 { return e.auditInvalidIDs.Load() }

func (e *Engine) emitFlowEnd(f *flow, up, down int64) {
	e.emitAudit(AuditEvent{
		Kind: AuditFlowEnded, DeviceID: f.dev, ServiceID: f.svc,
		Protocol: auditProtocol(f.proto, f.httpCompat), Reason: AuditReason(f.closeReason.Load()),
		BytesUp: up, BytesDown: down, Duration: time.Since(f.start),
	})
}

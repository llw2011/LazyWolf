package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/engine"
	"lazywolf/internal/paths"
)

func TestAuditRuntimeWritesAndDrains(t *testing.T) {
	dir := t.TempDir()
	if err := paths.Restrict(dir); err != nil {
		t.Fatal(err)
	}
	w, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := newAuditRuntime(w)
	a.emit(audit.AuditEvent{Actor: audit.ActorConsole, Action: audit.ActionDeviceRevoke, Outcome: audit.OutcomeSuccess, DeviceID: "dev_0123456789abcdef"})
	a.flows <- engine.AuditEvent{Kind: engine.AuditAccessDenied, At: time.Now(), DeviceID: "dev_0123456789abcdef", ServiceID: "svc_0123456789abcdef", Protocol: engine.AuditTCP, Reason: engine.AuditReasonNotGranted}
	a.flows <- engine.AuditEvent{Kind: engine.AuditFlowEnded, At: time.Now(), DeviceID: "dev_0123456789abcdef", ServiceID: "svc_0123456789abcdef", Protocol: engine.AuditTCP, Reason: engine.AuditReasonPolicyChanged, BytesUp: 123, BytesDown: 456, Duration: 1500 * time.Millisecond}
	a.close()
	if a.failed.Load() || a.dropped.Load() != 0 {
		t.Fatalf("audit degraded: failed=%v dropped=%d", a.failed.Load(), a.dropped.Load())
	}
	for name, wants := range map[string][]string{"audit.jsonl": {"device_revoke", "dev_0123456789abcdef", "not_granted", `"protocol":"tcp"`}, "conn.jsonl": {"policy_changed", `"bytes_up":123`, `"duration_ms":1500`}} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(b), want) {
				t.Fatalf("%s missing %q: %s", name, want, b)
			}
		}
	}
}

func TestPasswordAuditHasOutcomeButNoSecret(t *testing.T) {
	dir := t.TempDir()
	if err := paths.Restrict(dir); err != nil {
		t.Fatal(err)
	}
	if err := auditPasswordChange(dir, 0, false, false); err != nil {
		t.Fatal(err)
	}
	if err := auditPasswordChange(dir, 1, false, false); err != nil {
		t.Fatal(err)
	}
	if err := auditPasswordChange(dir, 1, true, false); err != nil {
		t.Fatal(err)
	}
	if err := auditPasswordChange(dir, 1, false, true); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(b), `"action":"password_update"`) != 4 || !strings.Contains(string(b), `"outcome":"success"`) || !strings.Contains(string(b), `"outcome":"failure"`) || !strings.Contains(string(b), `"outcome":"uncertain"`) || !strings.Contains(string(b), `"post_commit_error":true`) {
		t.Fatalf("unexpected password audit: %s", b)
	}
}

type blockedAuditWriter struct {
	started chan struct{}
	unblock chan struct{}
}

func (w *blockedAuditWriter) WriteAudit(audit.AuditEvent) error {
	select {
	case <-w.started:
	default:
		close(w.started)
	}
	<-w.unblock
	return errors.New("disk failure")
}
func (w *blockedAuditWriter) WriteConnection(audit.ConnectionEvent) error { return nil }
func (w *blockedAuditWriter) Close() error                                { return nil }

func TestAuditRuntimeBackpressureDoesNotBlockCaller(t *testing.T) {
	w := &blockedAuditWriter{started: make(chan struct{}), unblock: make(chan struct{})}
	a := newAuditRuntime(w)
	e := audit.AuditEvent{Actor: audit.ActorConsole, Action: audit.ActionDeviceRevoke, Outcome: audit.OutcomeSuccess}
	a.emit(e)
	select {
	case <-w.started:
	case <-time.After(time.Second):
		t.Fatal("worker did not start")
	}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			a.emit(e)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("audit queue blocked producer")
	}
	if a.dropped.Load() == 0 {
		t.Fatal("overflow not counted")
	}
	if first, last := a.droppedRange(); first == nil || last == nil || last.Before(*first) {
		t.Fatalf("drop range first=%v last=%v", first, last)
	}
	close(w.unblock)
	a.close()
	if !a.failed.Load() {
		t.Fatal("disk failure not surfaced")
	}
}

func TestUnauthenticatedFloodCannotFillCommittedQueue(t *testing.T) {
	w := &blockedAuditWriter{started: make(chan struct{}), unblock: make(chan struct{})}
	a := newAuditRuntime(w)
	denied := audit.AuditEvent{Actor: audit.ActorClaim, Action: audit.ActionClaimDeliver, Outcome: audit.OutcomeDenied}
	a.emit(denied)
	select {
	case <-w.started:
	case <-time.After(time.Second):
		t.Fatal("worker did not start")
	}
	for i := 0; i < 1000; i++ {
		a.emit(denied)
	}
	before := a.dropped.Load()
	a.emit(audit.AuditEvent{Actor: audit.ActorConsole, Action: audit.ActionDeviceRevoke, Outcome: audit.OutcomeSuccess})
	a.emit(audit.AuditEvent{Actor: audit.ActorConsole, Action: audit.ActionDeviceCreate, Outcome: audit.OutcomeUncertain})
	if a.dropped.Load() != before || len(a.critical) != 2 {
		t.Fatal("failure flood displaced committed operation")
	}
	close(w.unblock)
	a.close()
}

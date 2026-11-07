package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/paths"
)

func testDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := paths.Restrict(d); err != nil {
		t.Fatal(err)
	}
	return d
}
func sample() AuditEvent {
	return AuditEvent{Actor: ActorConsole, Action: ActionDeviceCreate, Outcome: OutcomeSuccess, DeviceID: "dev_0123456789abcdef"}
}

func TestPostCommitErrorRequiresSuccessfulOutcome(t *testing.T) {
	dir := testDir(t)
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := sample()
	e.PostCommitError = true
	if err := l.WriteAudit(e); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil || !strings.Contains(string(b), `"post_commit_error":true`) {
		t.Fatalf("missing fixed post-commit flag: %v", err)
	}
	e.Outcome = OutcomeFailure
	if !errors.Is(l.WriteAudit(e), ErrInvalid) {
		t.Fatal("post-commit flag accepted for unsuccessful outcome")
	}
}

func TestUncertainOutcomeIsSeparateFromPostCommitSuccess(t *testing.T) {
	dir := testDir(t)
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := AuditEvent{Actor: ActorSystem, Action: ActionPasswordUpdate, Outcome: OutcomeUncertain}
	if err := l.WriteAudit(e); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil || !strings.Contains(string(b), `"outcome":"uncertain"`) || strings.Contains(string(b), "post_commit_error") {
		t.Fatal("uncertain record was not distinct")
	}
	e.PostCommitError = true
	if !errors.Is(l.WriteAudit(e), ErrInvalid) {
		t.Fatal("uncertain outcome cannot claim post-commit success")
	}
}

func TestSchemaAndSeparation(t *testing.T) {
	d := testDir(t)
	l, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	tm := time.Date(2026, 2, 1, 9, 0, 0, 0, time.FixedZone("test", 8*3600))
	e := sample()
	e.Time = tm
	if err := l.WriteAudit(e); err != nil {
		t.Fatal(err)
	}
	if err := l.WriteConnection(ConnectionEvent{Time: tm, DeviceID: e.DeviceID, Protocol: ProtocolUDP, Reason: ReasonUnspecified, BytesUp: 12}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"audit.jsonl", "conn.jsonl"} {
		b, err := os.ReadFile(filepath.Join(d, name))
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Time  time.Time      `json:"time"`
			Event map[string]any `json:"event"`
		}
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		if !v.Time.Equal(tm) || v.Time.Location() != time.UTC {
			t.Fatalf("unexpected time %v", v.Time)
		}
		if strings.Contains(string(b), "test") || strings.Contains(string(b), "password") {
			t.Fatal("unexpected content")
		}
		if name == "conn.jsonl" && (v.Event["bytes_up"] != float64(12) || v.Event["service_id"] != nil) {
			t.Fatalf("unexpected conn: %s", b)
		}
	}
}
func TestInvalidFieldsRejected(t *testing.T) {
	d := testDir(t)
	l, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	tests := []AuditEvent{{}, {Actor: Actor("password"), Action: ActionLogin, Outcome: OutcomeFailure},
		{Actor: ActorConsole, Action: Action("https://example"), Outcome: OutcomeFailure},
		{Actor: ActorConsole, Action: ActionLogin, Outcome: OutcomeSuccess, DeviceID: "dev_secret"},
		{Actor: ActorConsole, Action: ActionLogin, Outcome: OutcomeSuccess, ClaimID: "clm_0123456789abcdeF"}}
	for _, e := range tests {
		if !errors.Is(l.WriteAudit(e), ErrInvalid) {
			t.Fatalf("accepted invalid event: %#v", e)
		}
	}
	if !errors.Is(l.WriteConnection(ConnectionEvent{DeviceID: "dev_0123456789abcdef", Protocol: Protocol("secret"), Reason: ReasonNormal}), ErrInvalid) {
		t.Fatal("accepted invalid protocol")
	}
	if !errors.Is(l.WriteConnection(ConnectionEvent{DeviceID: "dev_0123456789abcdef", Protocol: ProtocolHTTP, Reason: ReasonNormal}), ErrInvalid) {
		t.Fatal("accepted HTTP without service")
	}
	for _, name := range []string{"audit.jsonl", "conn.jsonl"} {
		fi, err := os.Stat(filepath.Join(d, name))
		if err != nil || fi.Size() != 0 {
			t.Fatalf("invalid event written: %s %v", name, err)
		}
	}
}

func TestEngineAuditDetailsAreFixedAndOptional(t *testing.T) {
	d := testDir(t)
	l, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := AuditEvent{Actor: ActorEngine, Action: ActionAccessDenied, Outcome: OutcomeDenied,
		DeviceID: "dev_0123456789abcdef", ServiceID: "svc_0123456789abcdef"}
	// An empty detail is valid for producers that cannot identify the cause.
	if err := l.WriteAudit(e); err != nil {
		t.Fatal(err)
	}
	reasons := []AuditReason{AuditReasonUnknownDevice, AuditReasonNoAddress, AuditReasonNoService,
		AuditReasonNotGranted, AuditReasonPolicyChanged}
	protocols := []Protocol{ProtocolTCP, ProtocolUDP, ProtocolHTTP, ProtocolDNS}
	for _, reason := range reasons {
		for _, protocol := range protocols {
			e.Reason, e.Protocol = reason, protocol
			if err := l.WriteAudit(e); err != nil {
				t.Fatalf("reason %q protocol %q: %v", reason, protocol, err)
			}
		}
	}
	for _, bad := range []AuditEvent{
		{Actor: ActorEngine, Action: ActionAccessDenied, Outcome: OutcomeDenied, Protocol: Protocol("secret-protocol")},
		{Actor: ActorEngine, Action: ActionAccessDenied, Outcome: OutcomeDenied, Reason: AuditReason("secret-reason")},
	} {
		if err := l.WriteAudit(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted untrusted detail: %v", err)
		}
	}
	f, err := os.Open(filepath.Join(d, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	count := 0
	for s.Scan() {
		var rec struct {
			Event AuditEvent `json:"event"`
		}
		if err := json.Unmarshal(s.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		if count == 0 && (rec.Event.Reason != "" || rec.Event.Protocol != "") {
			t.Fatal("unknown details must stay empty")
		}
		if count > 0 {
			i := count - 1
			if rec.Event.Reason != reasons[i/len(protocols)] || rec.Event.Protocol != protocols[i%len(protocols)] {
				t.Fatalf("wrong details in record %d: %+v", count, rec.Event)
			}
		}
		if strings.Contains(s.Text(), "secret-") {
			t.Fatal("untrusted detail was written")
		}
		count++
	}
	if s.Err() != nil || count != 1+len(reasons)*len(protocols) {
		t.Fatalf("records %d, error %v", count, s.Err())
	}
}
func TestConcurrentWrites(t *testing.T) {
	d := testDir(t)
	l, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	const workers, count = 8, 20
	var wg sync.WaitGroup
	errs := make(chan error, workers*count)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < count; j++ {
				if err := l.WriteAudit(sample()); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(d, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	n := 0
	for s.Scan() {
		n++
		if !json.Valid(s.Bytes()) {
			t.Fatalf("bad record %d", n)
		}
	}
	if s.Err() != nil || n != workers*count {
		t.Fatalf("records %d, error %v", n, s.Err())
	}
}
func TestRotationAndReopenPreserve(t *testing.T) {
	d := testDir(t)
	l, err := open(d, 350)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := l.WriteAudit(sample()); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= Backups; i++ {
		name := "audit.jsonl"
		if i > 0 {
			name += fmt.Sprintf(".%d", i)
		}
		b, err := os.ReadFile(filepath.Join(d, name))
		if err != nil || len(b) == 0 {
			t.Fatalf("rotation %s: %v", name, err)
		}
	}
	before, err := os.ReadFile(filepath.Join(d, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	l, err = open(d, 350)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(d, "audit.jsonl"))
	if string(before) != string(after) {
		t.Fatal("existing log changed by reopen")
	}
}

func TestOversizedExistingLogRejectedWithoutChanges(t *testing.T) {
	const limit = 80
	// Exercise both streams and both the current file and retained backups.
	// A complete final line ensures this tests the size check, not tail repair.
	for _, name := range []string{"audit.jsonl", "audit.jsonl.3", "conn.jsonl", "conn.jsonl.1"} {
		t.Run(name, func(t *testing.T) {
			d := testDir(t)
			p := filepath.Join(d, name)
			original := []byte("\"" + strings.Repeat("x", limit-2) + "\"\n")
			if err := os.WriteFile(p, original, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := paths.Restrict(p); err != nil {
				t.Fatal(err)
			}
			if l, err := open(d, limit); err == nil {
				l.Close()
				t.Fatal("accepted an oversized existing log")
			} else if !strings.Contains(err.Error(), "exceeds rotation limit") {
				t.Fatalf("unexpected preflight error: %v", err)
			}
			got, err := os.ReadFile(p)
			if err != nil || string(got) != string(original) {
				t.Fatalf("existing log changed: %v", err)
			}
			entries, err := os.ReadDir(d)
			if err != nil || len(entries) != 1 || entries[0].Name() != name {
				t.Fatalf("preflight created or removed files: %v, %v", entries, err)
			}
		})
	}
}

func TestExistingLogAtSizeLimitIsAccepted(t *testing.T) {
	const limit = 80
	d := testDir(t)
	p := filepath.Join(d, "audit.jsonl")
	original := []byte("\"" + strings.Repeat("x", limit-3) + "\"\n")
	if err := os.WriteFile(p, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := paths.Restrict(p); err != nil {
		t.Fatal(err)
	}
	l, err := open(d, limit)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(original) {
		t.Fatalf("existing log changed: %v", err)
	}
}

func TestIncompleteTailRejectedAndPreserved(t *testing.T) {
	d := testDir(t)
	p := filepath.Join(d, "audit.jsonl")
	data := []byte("{partial")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := paths.Restrict(p); err != nil {
		t.Fatal(err)
	}
	if l, err := Open(d); err == nil {
		l.Close()
		t.Fatal("accepted incomplete log")
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(data) {
		t.Fatal("existing file changed")
	}
}
func TestUnsafeFileRejected(t *testing.T) {
	d := testDir(t)
	outside := filepath.Join(testDir(t), "elsewhere")
	if err := os.WriteFile(outside, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(d, "audit.jsonl")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if l, err := Open(d); err == nil {
		l.Close()
		t.Fatal("accepted hard link")
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "original\n" {
		t.Fatal("linked file modified")
	}
}

func TestSymlinkRejected(t *testing.T) {
	d := testDir(t)
	out := filepath.Join(testDir(t), "elsewhere")
	if err := os.WriteFile(out, []byte("untouched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(out, filepath.Join(d, "conn.jsonl.1")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if l, err := Open(d); err == nil {
		l.Close()
		t.Fatal("accepted symlink")
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != "untouched\n" {
		t.Fatal("symlink target modified")
	}
	if _, err := os.Stat(filepath.Join(d, "audit.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preflight created audit file")
	}
}

func TestUnsafeACLRejected(t *testing.T) {
	d := testDir(t)
	p := filepath.Join(d, "audit.jsonl")
	if err := os.WriteFile(p, []byte("old\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	// Windows can inherit an unprotected DACL; Unix needs explicit chmod to
	// override the process umask. If this filesystem forces a protected ACL,
	// the platform-specific condition is unavailable and the test skips.
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	ok, _, err := paths.CheckRestricted(p)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Skip("filesystem supplied a protected ACL")
	}
	if l, err := Open(d); err == nil {
		l.Close()
		t.Fatal("accepted unsafe ACL")
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != "old\n" {
		t.Fatal("unsafe file changed")
	}
}
func TestFailureAndCloseReported(t *testing.T) {
	d := testDir(t)
	l, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.streams[0].f.Close(); err != nil {
		t.Fatal(err)
	}
	first := l.WriteAudit(sample())
	if first == nil {
		t.Fatal("write failure not reported")
	}
	if err := l.WriteAudit(sample()); err == nil {
		t.Fatal("poisoned writer resumed")
	}
	if err := l.Close(); err == nil {
		t.Fatal("close did not report failure")
	}
	if err := l.Close(); err == nil {
		t.Fatal("second close lost failure")
	}
	if err := l.WriteAudit(sample()); !errors.Is(err, ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
}

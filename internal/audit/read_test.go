package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/paths"
)

func TestReadReturnsWrittenRecordsAndBackups(t *testing.T) {
	dir := testDir(t)
	older := time.Date(2026, 11, 27, 6, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)
	backup := `{"time":"` + older.Format(time.RFC3339Nano) + `","event":{"actor":"console","action":"login","outcome":"success"}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl.1"), []byte(backup), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := paths.Restrict(filepath.Join(dir, "audit.jsonl.1")); err != nil {
		t.Fatal(err)
	}
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := sample()
	e.Time = newer
	if err := l.WriteAudit(e); err != nil {
		t.Fatal(err)
	}
	c := ConnectionEvent{Time: newer.Add(time.Minute), DeviceID: "dev_0123456789abcdef", ServiceID: "svc_0123456789abcdef", Protocol: ProtocolTCP, Reason: ReasonNormal, BytesUp: 10, BytesDown: 20, DurationMillis: 1500}
	if err := l.WriteConnection(c); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	recs, stats, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Skipped != 0 || len(recs) != 3 {
		t.Fatalf("records=%d skipped=%d", len(recs), stats.Skipped)
	}
	if recs[0].Action != ActionLogin || recs[0].Kind != KindAudit || !recs[0].Time.Equal(older) {
		t.Fatalf("backup: %+v", recs[0])
	}
	if recs[1].Action != ActionDeviceCreate || recs[1].DeviceID != e.DeviceID {
		t.Fatalf("audit: %+v", recs[1])
	}
	if recs[2].Kind != KindConnection || recs[2].BytesUp != 10 || recs[2].DurationMillis != 1500 {
		t.Fatalf("conn: %+v", recs[2])
	}
}

func TestFolderAuditRoundTrip(t *testing.T) {
	dir := testDir(t)
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	const deviceID = "dev_0123456789abcdef"
	const serviceID = "svc_0123456789abcdef"
	const tokenID = "atk_0123456789abcdef"
	events := []AuditEvent{
		{Action: ActionFolderPropose, Actor: ActorAgent, TokenID: tokenID, DeviceID: deviceID},
		{Action: ActionFolderConfirm, Actor: ActorConsole, DeviceID: deviceID, ServiceID: serviceID},
		{Action: ActionFolderReject, Actor: ActorConsole},
		{Action: ActionFolderCreate, Actor: ActorConsole, DeviceID: deviceID, ServiceID: serviceID},
		{Action: ActionFolderDelete, Actor: ActorConsole, DeviceID: deviceID, ServiceID: serviceID},
		{Action: ActionFolderWrite, Actor: ActorAgent, TokenID: tokenID, DeviceID: deviceID, ServiceID: serviceID},
		{Action: ActionFolderMkdir, Actor: ActorAgent, TokenID: tokenID, DeviceID: deviceID, ServiceID: serviceID},
		{Action: ActionFolderRemove, Actor: ActorAgent, TokenID: tokenID, DeviceID: deviceID, ServiceID: serviceID},
	}
	for i, e := range events {
		e.Time = time.Date(2026, 12, 13, 0, 0, i, 0, time.UTC)
		e.Outcome = OutcomeSuccess
		if err := l.WriteAudit(e); err != nil {
			t.Errorf("write %s: %v", e.Action, err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	records, stats, err := Read(dir)
	if err != nil || stats.Skipped != 0 || len(records) != len(events) {
		t.Fatalf("read %d records, skipped %d: %v", len(records), stats.Skipped, err)
	}
	for i, rec := range records {
		e := events[i]
		if rec.Action != e.Action || rec.Actor != e.Actor || rec.Outcome != OutcomeSuccess ||
			rec.DeviceID != e.DeviceID || rec.ServiceID != e.ServiceID || rec.TokenID != e.TokenID {
			t.Errorf("unexpected record for %s: %+v", e.Action, rec)
		}
	}
}

func TestReadKeepsCompleteLinesWhenTailIsTruncated(t *testing.T) {
	dir := testDir(t)
	at := time.Date(2026, 11, 27, 7, 0, 0, 0, time.UTC)
	complete := `{"time":"` + at.Format(time.RFC3339Nano) + `","event":{"actor":"console","action":"logout","outcome":"success"}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte(complete+"{partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := paths.Restrict(filepath.Join(dir, "audit.jsonl")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("Open must still reject an incomplete tail")
	}
	recs, stats, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Skipped != 1 || len(recs) != 1 || recs[0].Action != ActionLogout {
		t.Fatalf("records=%d skipped=%d recs=%+v", len(recs), stats.Skipped, recs)
	}
}

func TestReadSkipsMalformedLinesAndIgnoresUnknownFields(t *testing.T) {
	dir := testDir(t)
	at := time.Date(2026, 11, 27, 8, 0, 0, 0, time.UTC)
	secret := `{"time":"` + at.Format(time.RFC3339Nano) + `","event":{"actor":"console","action":"login","outcome":"success","password":"s3cret","token":"private-token-test"}}` + "\n"
	bad := "not-json\n"
	empty := "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte(secret+bad+empty), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := paths.Restrict(filepath.Join(dir, "audit.jsonl")); err != nil {
		t.Fatal(err)
	}
	recs, stats, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Skipped != 1 || len(recs) != 1 || recs[0].Action != ActionLogin {
		t.Fatalf("records=%d skipped=%d recs=%+v", len(recs), stats.Skipped, recs)
	}
	enc, err := json.Marshal(recs[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(enc), "s3cret") || strings.Contains(string(enc), "private-token-test") || strings.Contains(string(enc), "password") {
		t.Fatalf("raw secret leaked into typed record: %s", enc)
	}
}

func TestReadRejectsUnrestrictedDirectory(t *testing.T) {
	d := t.TempDir()
	if _, _, err := Read(d); err == nil {
		t.Fatal("expected restricted-ACL error")
	}
}

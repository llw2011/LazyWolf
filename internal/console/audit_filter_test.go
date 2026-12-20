package console

import (
	"bytes"
	"encoding/csv"
	"net/url"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

// GET /api/audit/records?kind=&q=&from=&to=&limit= narrows the remaining
// records without widening the export: the CSV honours the same filter,
// the response echoes what was applied, and the unfiltered shape is
// unchanged.
func TestAuditRecordsFilterAndFilteredExport(t *testing.T) {
	base := time.Date(2026, 11, 27, 6, 0, 0, 0, time.UTC)
	var snap AuditLogSnapshot
	ts := newTS(t, true, func(c *Config) {
		c.AuditLog = func() (AuditLogSnapshot, error) { return snap, nil }
	})
	ts.login()

	dev := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "书房电脑"}))
	phone := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "妈妈的手机"}))
	svc := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "远程桌面", "port": 3389, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 3389}))
	snap = AuditLogSnapshot{
		Skipped: 2,
		Records: []AuditLogRecord{
			{Time: base, Kind: "audit", Action: "device_create", Outcome: "success", DeviceID: dev.ID},
			{Time: base.Add(time.Minute), Kind: "connection", Reason: "normal", DeviceID: dev.ID, ServiceID: svc.ID, Protocol: "tcp", BytesUp: 10, BytesDown: 20, DurationMillis: 900},
			{Time: base.Add(2 * time.Minute), Kind: "audit", Action: "grant_add", Outcome: "success", DeviceID: phone.ID, ServiceID: svc.ID},
			{Time: base.Add(3 * time.Minute), Kind: "connection", Reason: "idle", DeviceID: phone.ID, ServiceID: svc.ID, Protocol: "tcp"},
			{Time: base.Add(4 * time.Minute), Kind: "audit", Action: "device_revoke", Outcome: "success", DeviceID: phone.ID},
			{Time: base.Add(5 * time.Minute), Kind: "audit", Action: "login", Outcome: "failure"},
		},
	}

	get := func(rawQuery string) (auditRecordsResponse, *auditRecordsResponse) {
		t.Helper()
		w := ts.req("GET", "/api/audit/records?"+rawQuery, nil)
		want(t, w, 200, "")
		v := body[auditRecordsResponse](t, w)
		if v.Recent == nil {
			t.Fatalf("recent must be an array: %s", w.Body)
		}
		return v, &v
	}

	// No filter keeps the fixed recent window and the whole-set totals.
	plain, _ := get("")
	if plain.Filter != nil || plain.Total != 0 || len(plain.Recent) != 6 || plain.Operations != 4 || plain.Connections != 2 {
		t.Fatalf("unfiltered changed shape: %+v", plain)
	}

	// kind narrows to one stream and reports the match count.
	conns, _ := get("kind=connection")
	if conns.Filter == nil || conns.Filter.Kind != "connection" || conns.Total != 2 || len(conns.Recent) != 2 {
		t.Fatalf("connection filter: %+v", conns)
	}
	for _, item := range conns.Recent {
		if item.Kind != "connection" {
			t.Fatalf("non-connection leaked: %+v", item)
		}
	}
	// The on-disk kind for console mutations is "audit"; the API exposes
	// the same stream as "operation" and rejects the raw token.
	if w := ts.req("GET", "/api/audit/records?kind=audit", nil); w.Code != 400 {
		t.Fatalf("raw kind accepted: %d %s", w.Code, w.Body)
	}

	// q searches only the rendered text (names and labels), never IDs.
	byName, _ := get("q=" + url.QueryEscape("妈妈的手机"))
	if byName.Total != 3 || len(byName.Recent) != 3 {
		t.Fatalf("name search: %+v", byName)
	}
	for _, item := range byName.Recent {
		if item.DeviceName != "妈妈的手机" {
			t.Fatalf("unrelated record matched: %+v", item)
		}
	}
	byID, _ := get("q=" + url.QueryEscape(dev.ID))
	if byID.Total != 0 || len(byID.Recent) != 0 {
		t.Fatalf("identifier search must not match: %+v", byID)
	}
	if byAction, _ := get("q=" + url.QueryEscape("撤销")); byAction.Total != 1 || byAction.Recent[0].Title != "撤销设备" {
		t.Fatalf("action label search: %+v", byAction)
	}

	// from/to use half-open bounds; a bare date as "to" covers that day.
	fromISO := base.Add(2 * time.Minute).Format(time.RFC3339)
	window, _ := get("from=" + url.QueryEscape(fromISO))
	if window.Total != 4 || window.Filter.From == nil {
		t.Fatalf("from filter: %+v", window)
	}
	if last := window.Recent[0]; last.Title != "登录" {
		t.Fatalf("newest first: %+v", last)
	}
	day := base.Format("2006-01-02")
	whole, _ := get("from=2026-11-27&to=" + day)
	if whole.Total != 6 {
		t.Fatalf("whole day: %+v", whole)
	}
	if empty, _ := get("to=2026-11-26"); empty.Total != 0 || len(empty.Recent) != 0 || empty.Available != true {
		t.Fatalf("before any record: %+v", empty)
	}

	// limit caps the page but keeps the total, newest first.
	page, _ := get("q=" + url.QueryEscape("书房电脑") + "&limit=1")
	if page.Total != 2 || len(page.Recent) != 1 || page.Recent[0].Title != "一次连接结束" {
		t.Fatalf("limit with query: %+v", page)
	}
	all, _ := get("q=" + url.QueryEscape("书房电脑") + "&limit=999")
	if all.Total != 2 || len(all.Recent) != 2 {
		t.Fatalf("clamped limit: %+v", all)
	}
	tooBig := body[auditRecordsResponse](t, ts.req("GET", "/api/audit/records?limit=999", nil))
	if len(tooBig.Recent) != 6 || tooBig.Filter == nil {
		t.Fatalf("limit-only request stays filtered: %+v", tooBig)
	}

	// A filtered export writes exactly the matched rows.
	exp := ts.req("GET", "/api/audit/export?kind=connection", nil)
	want(t, exp, 200, "")
	for _, id := range []string{dev.ID, phone.ID, svc.ID} {
		if bytes.Contains(exp.Body.Bytes(), []byte(id)) {
			t.Fatalf("export leaked %s", id)
		}
	}
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(exp.Body.Bytes(), []byte{0xEF, 0xBB, 0xBF}))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0][0] != "时间" {
		t.Fatalf("filtered csv rows: %#v", rows)
	}
	for _, row := range rows[1:] {
		if row[1] != "连接" {
			t.Fatalf("filtered csv kept an operation: %#v", row)
		}
	}

	// Invalid values are refused before any read.
	for _, bad := range []string{"kind=login", "from=yesterday", "to=2026-13-01", "limit=0", "limit=abc", "from=2026-11-28&to=2026-11-27"} {
		w := ts.req("GET", "/api/audit/records?"+bad, nil)
		want(t, w, 400, "invalid")
		want(t, ts.req("GET", "/api/audit/export?"+bad, nil), 400, "invalid")
	}
}

// The filter also applies to an audit-scoped agent token: it may narrow the
// same records it can already read, and it still cannot mutate.
func TestAuditRecordsFilterAgentToken(t *testing.T) {
	base := time.Date(2026, 11, 27, 6, 0, 0, 0, time.UTC)
	snap := AuditLogSnapshot{Records: []AuditLogRecord{
		{Time: base, Kind: "audit", Action: "login", Outcome: "success"},
		{Time: base.Add(time.Minute), Kind: "connection", Reason: "normal", Protocol: "tcp"},
	}}
	var events int
	ts := newTS(t, true, func(c *Config) {
		c.AuditLog = func() (AuditLogSnapshot, error) { return snap, nil }
		c.Audit = func(audit.AuditEvent) { events++ }
	})
	ts.login()
	_, secret := createToken(t, ts, "reader", []string{store.ScopeAudit})

	r := ts.req("GET", "/api/audit/records?kind=connection", nil, bearer(secret))
	want(t, r, 200, "")
	v := body[auditRecordsResponse](t, r)
	if v.Filter == nil || v.Total != 1 || len(v.Recent) != 1 || v.Recent[0].Kind != "connection" {
		t.Fatalf("agent filtered view: %+v", v)
	}
	if strings.Contains(r.Body.String(), secret) {
		t.Fatal("token secret leaked")
	}
	want(t, ts.req("GET", "/api/audit/export?kind=connection", nil, bearer(secret)), 403, "forbidden")
}

package console

import (
	"bytes"
	"encoding/csv"
	"errors"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/audit"
)

func TestAuditHealthAcknowledgement(t *testing.T) {
	health := AuditHealth{}
	var events int
	ts := newTS(t, true, func(c *Config) {
		c.Audit = func(audit.AuditEvent) { events++ }
		c.AuditHealth = func() AuditHealth { return health }
	})
	want(t, ts.req("POST", "/api/audit/ack", map[string]string{}), 401, "unauthenticated")
	ts.login()
	events = 0
	get := func() AuditHealth {
		t.Helper()
		w := ts.req("GET", "/api/status", nil)
		want(t, w, 200, "")
		return body[struct {
			Audit AuditHealth `json:"audit"`
		}](t, w).Audit
	}
	health.Dropped = 57
	health.FirstDroppedAt = ptrTime(time.Date(2026, 11, 27, 7, 1, 0, 0, time.UTC))
	health.LastDroppedAt = ptrTime(time.Date(2026, 11, 27, 7, 3, 0, 0, time.UTC))
	got := get()
	if !got.Degraded || got.Dropped != 57 || got.Acknowledged || got.Failed || got.FirstDroppedAt == nil || got.LastDroppedAt == nil {
		t.Fatalf("dropped warning: %+v", got)
	}
	w := ts.req("POST", "/api/audit/ack", map[string]string{})
	want(t, w, 200, "")
	acked := body[AuditHealth](t, w)
	if !acked.Acknowledged || acked.Dropped != 57 || events != 0 {
		t.Fatalf("ack: %+v events=%d", acked, events)
	}
	if got := get(); !got.Acknowledged || got.Dropped != 57 || !got.Degraded {
		t.Fatalf("acked status: %+v", got)
	}
	health.Dropped = 58
	if got := get(); got.Acknowledged || got.Dropped != 58 {
		t.Fatalf("new loss must show again: %+v", got)
	}
	health.Dropped = 58
	health.Failed = true
	if got := get(); !got.Failed || got.Acknowledged {
		t.Fatalf("failed must show: %+v", got)
	}
}

func TestPurposeAuditSeparatesSubmissionFromDecision(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct{ action, outcome, title, result string }{
		{"purpose_request", "success", "申请更改用途", "已提交"},
		{"purpose_approve", "success", "用途变更申请", "已批准"},
		{"purpose_reject", "success", "用途变更申请", "已拒绝"},
		{"purpose_cancel", "success", "用途变更申请", "已撤回"},
		{"purpose_request", "failure", "申请更改用途", "失败"},
		{"purpose_approve", "denied", "批准更改用途", "未成功"},
		{"purpose_reject", "uncertain", "拒绝更改用途", "结果不确定"},
	} {
		got := s.presentAuditRecord(AuditLogRecord{Kind: "audit", Action: tc.action, Outcome: tc.outcome})
		if got.Title != tc.title || got.Result != tc.result {
			t.Errorf("%s %s: got %q %q, want %q %q", tc.action, tc.outcome, got.Title, got.Result, tc.title, tc.result)
		}
	}
}

func TestAuditRecordsAndExport(t *testing.T) {
	at := time.Date(2026, 11, 27, 6, 0, 0, 0, time.UTC)
	var snap AuditLogSnapshot
	ts := newTS(t, true, func(c *Config) {
		c.AuditLog = func() (AuditLogSnapshot, error) { return snap, nil }
	})
	want(t, ts.req("GET", "/api/audit/records", nil), 401, "unauthenticated")
	want(t, ts.req("GET", "/api/audit/export", nil), 401, "unauthenticated")
	ts.login()

	created := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "书房电脑"}))
	svc := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "远程桌面", "port": 3389, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 3389}))
	snap = AuditLogSnapshot{
		Skipped: 1,
		Records: []AuditLogRecord{
			{Time: at, Kind: "audit", Action: "device_revoke", Outcome: "success", DeviceID: created.ID},
			{Time: at.Add(time.Minute), Kind: "connection", Reason: "normal", DeviceID: created.ID, ServiceID: svc.ID, BytesUp: 1500, BytesDown: 2048, DurationMillis: 2500, Protocol: "tcp"},
			{Time: at.Add(2 * time.Minute), Kind: "audit", Action: "login", Outcome: "success"},
		},
	}

	w := ts.req("GET", "/api/audit/records", nil)
	want(t, w, 200, "")
	view := body[auditRecordsResponse](t, w)
	if !view.Available || view.Operations != 2 || view.Connections != 1 || view.Skipped != 1 || len(view.Recent) != 3 {
		t.Fatalf("view: %+v", view)
	}
	if view.Recent[0].Title != "登录" || view.Recent[0].Result != "成功" || view.Recent[0].Kind != "operation" {
		t.Fatalf("newest: %+v", view.Recent[0])
	}
	if view.Recent[1].Title != "一次连接结束" || view.Recent[1].DeviceName != "书房电脑" || view.Recent[1].ServiceName != "远程桌面" || !strings.Contains(view.Recent[1].Detail, "发送") {
		t.Fatalf("connection: %+v", view.Recent[1])
	}
	if view.Recent[2].Title != "撤销设备" || view.Recent[2].DeviceName != "书房电脑" {
		t.Fatalf("revoke: %+v", view.Recent[2])
	}
	enc := w.Body.String()
	if strings.Contains(enc, created.ID) || strings.Contains(enc, svc.ID) || strings.Contains(enc, "dev_") || strings.Contains(enc, "svc_") {
		t.Fatalf("raw identifiers leaked: %s", enc)
	}

	exp := ts.req("GET", "/api/audit/export", nil)
	want(t, exp, 200, "")
	if !strings.Contains(exp.Header().Get("Content-Type"), "text/csv") || !strings.Contains(exp.Header().Get("Content-Disposition"), "filename*=UTF-8''") {
		t.Fatalf("headers: %v", exp.Header())
	}
	raw := exp.Body.Bytes()
	if len(raw) < 3 || raw[0] != 0xEF || raw[1] != 0xBB || raw[2] != 0xBF {
		t.Fatalf("missing BOM")
	}
	if strings.Contains(string(raw), created.ID) || strings.Contains(string(raw), "s3cret") {
		t.Fatalf("export leaked identifiers or secrets")
	}
	rows, err := csv.NewReader(bytes.NewReader(raw[3:])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || rows[0][0] != "时间" || !strings.Contains(rows[1][2], "撤销设备") || !strings.Contains(rows[2][4], "书房电脑") || rows[3][2] != "登录" {
		t.Fatalf("csv rows: %#v", rows)
	}
}

func TestFolderAuditLabels(t *testing.T) {
	for action, want := range map[audit.Action]string{
		audit.ActionFolderPropose: "建议共享文件夹",
		audit.ActionFolderConfirm: "批准共享文件夹",
		audit.ActionFolderReject:  "拒绝共享文件夹",
		audit.ActionFolderCreate:  "添加共享文件夹",
		audit.ActionFolderDelete:  "移除共享文件夹",
		audit.ActionFolderWrite:   "写入共享文件",
		audit.ActionFolderMkdir:   "新建共享子目录",
		audit.ActionFolderRemove:  "删除共享文件或空目录",
	} {
		if got := auditActionLabel(string(action)); got != want {
			t.Errorf("label for %s = %q, want %q", action, got, want)
		}
	}
}

func TestAuditRecordsUnavailableAndMissingCallback(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	w := ts.req("GET", "/api/audit/records", nil)
	want(t, w, 200, "")
	view := body[auditRecordsResponse](t, w)
	if view.Available || view.Recent == nil {
		t.Fatalf("nil callback: %+v", view)
	}
	want(t, ts.req("GET", "/api/audit/export", nil), 503, "unavailable")

	ts2 := newTS(t, true, func(c *Config) {
		c.AuditLog = func() (AuditLogSnapshot, error) { return AuditLogSnapshot{}, errors.New("disk") }
	})
	ts2.login()
	want(t, ts2.req("GET", "/api/audit/records", nil), 503, "unavailable")
	want(t, ts2.req("GET", "/api/audit/export", nil), 503, "unavailable")
	if strings.Contains(ts2.req("GET", "/api/audit/records", nil).Body.String(), "disk") {
		t.Fatal("raw error leaked")
	}
}

func TestAuditWarningStaticCopy(t *testing.T) {
	ts := newTS(t, true)
	page := ts.req("GET", "/", nil).Body.String()
	js := ts.req("GET", "/app.js", nil).Body.String()
	css := ts.req("GET", "/app.css", nil).Body.String()
	assets := page + js
	for _, fragment := range []string{
		`data-page="logs"`,
		`id="page-logs"`,
		"有操作没记进日志，去查看",
		"日志目前无法保存",
		"条操作没记进日志",
		"导出已保存的记录",
		"我知道了",
		"暂时无法读取已保存的记录，请稍后再试。",
	} {
		if !strings.Contains(assets, fragment) {
			t.Fatalf("missing %q", fragment)
		}
	}
	if strings.Contains(page, `id="auditRecordsDialog"`) || strings.Contains(page, `id="auditWarning"`) {
		t.Fatal("old audit records dialog or home card still present")
	}
	if strings.Contains(js, "这次启动有 ") || strings.Contains(js, `unavailable: "暂时无法读取已保存的记录`) {
		t.Fatal("old startup-record wording or global unavailable toast mapping still present")
	}
	if !strings.Contains(js, "function renderLogs") || !strings.Contains(js, "clearNotice") || !strings.Contains(css, "audit-notice") {
		t.Fatal("log page or dismissible notice markup missing")
	}
	mainStart := strings.Index(page, `<main class="workspace">`)
	mainEnd := strings.Index(page, `</main>`)
	logsAt := strings.Index(page, `id="page-logs"`)
	if mainStart < 0 || mainEnd < 0 || logsAt < 0 || logsAt < mainStart || logsAt > mainEnd {
		t.Fatal("page-logs must live inside main.workspace so records are not pushed below the app shell")
	}
	if !strings.Contains(css, ".log-page-list") || strings.Contains(css, ".log-page-list{max-height:none}") {
		t.Fatal("log page list must keep an in-pane max-height")
	}

	if strings.Contains(js, "innerHTML") {
		t.Fatal("page uses innerHTML")
	}
}

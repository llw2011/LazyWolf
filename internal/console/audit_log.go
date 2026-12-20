package console

import (
	"encoding/csv"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/authguard"
	"lazywolf/internal/store"
)

const auditRecordsRecentLimit = 50

// auditQueryLimit is the page size used when a filter is requested. The
// unfiltered response keeps its fixed recent window so existing clients
// and tests see the same shape.
const auditQueryLimit = 200

var errAuditLogUnavailable = errors.New("audit log unavailable")

// AuditLogSnapshot is the remaining on-disk audit data, without file paths
// or credentials. Names are resolved by the console when serving a view.
type AuditLogSnapshot struct {
	Records []AuditLogRecord
	Skipped int
}

// AuditLogRecord is one remaining record in a fixed, typed shape.
type AuditLogRecord struct {
	Time            time.Time
	Kind            string
	Actor           string
	Action          string
	Outcome         string
	DeviceID        string
	ServiceID       string
	ClaimID         string
	TokenID         string
	Protocol        string
	Reason          string
	PostCommitError bool
	BytesUp         uint64
	BytesDown       uint64
	DurationMillis  uint64
}

type auditRecordView struct {
	Time        time.Time `json:"time"`
	Kind        string    `json:"kind"`
	KindLabel   string    `json:"kind_label"`
	Title       string    `json:"title"`
	Result      string    `json:"result,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	DeviceName  string    `json:"device_name,omitempty"`
	ServiceName string    `json:"service_name,omitempty"`
	TokenID     string    `json:"token_id,omitempty"`
}

type auditRecordsResponse struct {
	Protection  *protectionSummary `json:"protection,omitempty"`
	Available   bool               `json:"available"`
	Operations  int                `json:"operations"`
	Connections int                `json:"connections"`
	Skipped     int                `json:"skipped,omitempty"`
	FirstAt     *time.Time         `json:"first_at,omitempty"`
	LastAt      *time.Time         `json:"last_at,omitempty"`
	Recent      []auditRecordView  `json:"recent"`
	// Filter echo and total only appear for a filtered request.
	Filter *auditFilterView `json:"filter,omitempty"`
	Total  int              `json:"total,omitempty"`
}

// These counters are separate from the persisted, filterable audit records.
// Never expose the global totals through a scoped agent's audit access.
type protectionSummary struct {
	AgentFailed  uint64 `json:"agent_failed,omitempty"`
	AgentLimited uint64 `json:"agent_limited,omitempty"`
	RelayFailed  uint64 `json:"relay_failed,omitempty"`
	RelayLimited uint64 `json:"relay_limited,omitempty"`
}

func (s *Server) protectionSummary() *protectionSummary {
	a := s.agentGuard.Snapshot()
	var h authguard.Stats
	if s.cfg.RelayAuth != nil {
		h = s.cfg.RelayAuth()
	}
	out := protectionSummary{
		AgentFailed: a.Failed, AgentLimited: a.Throttled + a.Busy,
		RelayFailed: h.Failed, RelayLimited: h.Throttled + h.Busy,
	}
	if out == (protectionSummary{}) {
		return nil
	}
	return &out
}

// auditFilterView is what a filtered request actually applied, so the
// page can show "matching N of M" and the user can see the clamped range.
type auditFilterView struct {
	Kind  string     `json:"kind,omitempty"`
	Query string     `json:"query,omitempty"`
	From  *time.Time `json:"from,omitempty"`
	To    *time.Time `json:"to,omitempty"`
}

// listAuditRecords serves the recent window, or a filtered page when any
// of kind/q/from/to/limit is present. Filtering never widens what the UI
// exports: the CSV keeps the full remaining set.
func (s *Server) listAuditRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filtered := q.Has("kind") || q.Has("q") || q.Has("from") || q.Has("to") || q.Has("limit")
	req, bad := parseAuditFilter(q)
	if bad != "" {
		writeErr(w, http.StatusBadRequest, "invalid", bad)
		return
	}
	tok, agent := agentTokenFrom(r)
	var protection *protectionSummary
	if !filtered && !agent {
		protection = s.protectionSummary()
	}
	snap, err, ok := s.loadAuditLog()
	if !ok {
		writeJSON(w, http.StatusOK, auditRecordsResponse{Recent: []auditRecordView{}, Protection: protection})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, struct {
			apiError
			Protection *protectionSummary `json:"protection,omitempty"`
		}{apiError{"unavailable", "temporarily unable to read the remaining records"}, protection})
		return
	}
	if agent {
		snap = s.agentAuditSnapshot(tok, snap)
	}
	var out auditRecordsResponse
	if filtered {
		out = s.auditRecordsFiltered(snap, req)
	} else {
		out = s.auditRecordsView(snap, auditRecordsRecentLimit)
		out.Protection = protection
	}
	if s.agentPermissionsCurrent(w, r) {
		writeJSON(w, http.StatusOK, out)
	}
}

// Restrict the snapshot before searching, counts and dates. Legacy tokens
// used one service allowlist for audit records, including deleted services.
func (s *Server) agentAuditSnapshot(tok store.AgentToken, snap AuditLogSnapshot) AuditLogSnapshot {
	allFolders := tok.AppAccess == "" || (len(tok.FolderIDs) == 0 &&
		(tok.HasScope(store.ScopeFilesRead) || tok.HasScope(store.ScopeFilesWrite)))
	if len(tok.DeviceIDs) == 0 && tok.AllowsAllApps() && allFolders {
		return snap
	}
	allowed := tok.AllowsService
	if tok.AppAccess != "" {
		// App and folder IDs have the same prefix. Resolve each service once
		// and exclude unknown IDs whose type or provider cannot be verified.
		ids := map[string]bool{"": tok.AllowsAllApps()}
		for _, sv := range s.st.Services() {
			ids[sv.ID] = agentCanSeeService(tok, sv)
		}
		allowed = func(id string) bool { return ids[id] }
	}
	var visible AuditLogSnapshot
	for _, rec := range snap.Records {
		// Proposals and rejected folder operations may have no service ID.
		if !allFolders && rec.ServiceID == "" && strings.HasPrefix(rec.Action, "folder_") {
			continue
		}
		if tok.AllowsDevice(rec.DeviceID) && allowed(rec.ServiceID) {
			visible.Records = append(visible.Records, rec)
		}
	}
	return visible
}

func (s *Server) exportAuditRecords(w http.ResponseWriter, r *http.Request) {
	req, bad := parseAuditFilter(r.URL.Query())
	if bad != "" {
		writeErr(w, http.StatusBadRequest, "invalid", bad)
		return
	}
	snap, err, ok := s.loadAuditLog()
	if !ok || err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "temporarily unable to export the remaining records")
		return
	}
	recs, _, _ := s.matchAuditRecords(snap, req)
	day := s.cfg.Now().In(time.Local).Format("2006-01-02")
	name := "懒狼-已保存的操作记录-" + day + ".csv"
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="lazywolf-audit-records-`+day+`.csv"; filename*=UTF-8''`+url.PathEscape(name))
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return
	}
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"时间", "类别", "动作", "结果", "设备", "应用", "说明"})
	for _, rec := range recs {
		view := s.presentAuditRecord(rec)
		_ = cw.Write([]string{
			view.Time.In(time.Local).Format("2006-01-02 15:04:05"),
			view.KindLabel,
			view.Title,
			view.Result,
			view.DeviceName,
			view.ServiceName,
			view.Detail,
		})
	}
	cw.Flush()
}

func (s *Server) acknowledgeAudit(w http.ResponseWriter, _ *http.Request) {
	health := s.auditHealth()
	s.auditAckMu.Lock()
	s.auditAckDropped = health.Dropped
	s.auditAckRedacted = health.RedactedIDs
	s.auditAckFailed = health.Failed
	s.auditAckSet = true
	s.auditAckMu.Unlock()
	health.Acknowledged = health.Degraded
	writeJSON(w, http.StatusOK, health)
}

func (s *Server) loadAuditLog() (snap AuditLogSnapshot, err error, ok bool) {
	if s.cfg.AuditLog == nil {
		return AuditLogSnapshot{}, nil, false
	}
	ok = true
	defer func() {
		if recover() != nil {
			snap = AuditLogSnapshot{}
			err = errAuditLogUnavailable
		}
	}()
	snap, err = s.cfg.AuditLog()
	return snap, err, true
}

func (s *Server) auditAcknowledged(health AuditHealth) bool {
	s.auditAckMu.Lock()
	defer s.auditAckMu.Unlock()
	if !s.auditAckSet || !health.Degraded {
		return false
	}
	if health.Dropped > s.auditAckDropped || health.RedactedIDs > s.auditAckRedacted {
		return false
	}
	if health.Failed && !s.auditAckFailed {
		return false
	}
	return true
}

func (s *Server) auditRecordsView(snap AuditLogSnapshot, limit int) auditRecordsResponse {
	out := auditRecordsResponse{Available: true, Skipped: snap.Skipped, Recent: []auditRecordView{}}
	if len(snap.Records) == 0 {
		return out
	}
	out.FirstAt = ptrTime(snap.Records[0].Time)
	out.LastAt = ptrTime(snap.Records[len(snap.Records)-1].Time)
	for _, rec := range snap.Records {
		if rec.Kind == "connection" {
			out.Connections++
		} else {
			out.Operations++
		}
	}
	start := 0
	if limit > 0 && len(snap.Records) > limit {
		start = len(snap.Records) - limit
	}
	recent := snap.Records[start:]
	for i := len(recent) - 1; i >= 0; i-- {
		out.Recent = append(out.Recent, s.presentAuditRecord(recent[i]))
	}
	return out
}

// auditFilter is the parsed form of the query string. Only fixed enums and
// a bounded free-text search leave the URL; nothing becomes a file path.
type auditFilter struct {
	kind  string
	query string
	from  time.Time
	to    time.Time
	limit int
}

const auditQueryMaxRunes = 64

func parseAuditFilter(q url.Values) (auditFilter, string) {
	f := auditFilter{limit: auditQueryLimit}
	switch kind := strings.TrimSpace(q.Get("kind")); kind {
	case "", "operation", "connection":
		f.kind = kind
	default:
		return f, "kind must be operation, connection or empty"
	}
	f.query = strings.TrimSpace(q.Get("q"))
	if r := []rune(f.query); len(r) > auditQueryMaxRunes {
		f.query = string(r[:auditQueryMaxRunes])
	}
	f.query = strings.ToLower(f.query)
	for _, part := range []struct {
		key  string
		dst  *time.Time
		name string
	}{{"from", &f.from, "from"}, {"to", &f.to, "to"}} {
		raw := strings.TrimSpace(q.Get(part.key))
		if raw == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			t, err = time.Parse("2006-01-02", raw)
		}
		if err != nil {
			return f, part.name + " must be RFC3339 or YYYY-MM-DD"
		}
		*part.dst = t
	}
	if !f.from.IsZero() && !f.to.IsZero() && f.to.Before(f.from) {
		return f, "to is before from"
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return f, "limit must be a positive integer"
		}
		if n > auditQueryLimit {
			n = auditQueryLimit
		}
		f.limit = n
	}
	return f, ""
}

// auditRecordHaystack is the searchable text of one record: the same
// labels the page and the CSV show, never raw IDs or file paths.
func (s *Server) auditRecordHaystack(rec AuditLogRecord) string {
	v := s.presentAuditRecord(rec)
	return strings.ToLower(strings.Join([]string{
		v.KindLabel, v.Title, v.Result, v.DeviceName, v.ServiceName, v.Detail, v.TokenID,
	}, "\x00"))
}

// matchAuditRecords returns the matching records oldest-first plus the
// applied filter view. A whole-day "to" date means that entire day.
func (s *Server) matchAuditRecords(snap AuditLogSnapshot, f auditFilter) ([]AuditLogRecord, auditFilterView, bool) {
	to := f.to
	if !to.IsZero() {
		if h, m, sec := to.Clock(); h == 0 && m == 0 && sec == 0 && to.Nanosecond() == 0 {
			to = to.AddDate(0, 0, 1)
		}
	}
	view := auditFilterView{Kind: f.kind, Query: f.query}
	if !f.from.IsZero() {
		view.From = ptrTime(f.from)
	}
	if !to.IsZero() {
		view.To = ptrTime(to)
	}
	out := make([]AuditLogRecord, 0, len(snap.Records))
	for _, rec := range snap.Records {
		if f.kind != "" && rec.Kind != f.kind {
			continue
		}
		if !f.from.IsZero() && rec.Time.Before(f.from) {
			continue
		}
		if !to.IsZero() && !rec.Time.Before(to) {
			continue
		}
		if f.query != "" && !strings.Contains(s.auditRecordHaystack(rec), f.query) {
			continue
		}
		out = append(out, rec)
	}
	return out, view, true
}

// auditRecordsFiltered serves a filtered page: newest first, capped at
// limit, with the match total so the page can explain what is hidden.
func (s *Server) auditRecordsFiltered(snap AuditLogSnapshot, f auditFilter) auditRecordsResponse {
	out := auditRecordsResponse{Available: true, Skipped: snap.Skipped, Recent: []auditRecordView{}}
	for _, rec := range snap.Records {
		if rec.Kind == "connection" {
			out.Connections++
		} else {
			out.Operations++
		}
	}
	if len(snap.Records) != 0 {
		out.FirstAt = ptrTime(snap.Records[0].Time)
		out.LastAt = ptrTime(snap.Records[len(snap.Records)-1].Time)
	}
	matched, view, _ := s.matchAuditRecords(snap, f)
	out.Filter = &view
	out.Total = len(matched)
	start := 0
	if len(matched) > f.limit {
		start = len(matched) - f.limit
	}
	for i := len(matched) - 1; i >= start; i-- {
		out.Recent = append(out.Recent, s.presentAuditRecord(matched[i]))
	}
	return out
}

func (s *Server) presentAuditRecord(rec AuditLogRecord) auditRecordView {
	view := auditRecordView{
		Time:        rec.Time,
		Kind:        "operation",
		KindLabel:   "操作",
		Title:       auditActionLabel(rec.Action),
		Result:      auditOutcomeLabel(rec.Outcome),
		DeviceName:  s.auditName(rec.DeviceID, "dev_"),
		ServiceName: s.auditName(rec.ServiceID, "svc_"),
		TokenID:     rec.TokenID,
	}
	if rec.Kind == "connection" {
		view.Kind = "connection"
		view.KindLabel = "连接"
		view.Title = "一次连接结束"
		view.Result = auditConnectionReasonLabel(rec.Reason)
		view.Detail = auditTrafficDetail(rec.BytesUp, rec.BytesDown, rec.DurationMillis)
		return view
	}
	if rec.Actor == "agent" && rec.TokenID == "" && rec.Outcome == "denied" {
		switch rec.Action {
		case "access_denied":
			view.Title = "助手凭据无效"
		case "rate_limit":
			view.Title = "助手验证请求过多"
		}
	}
	// The device's successful submission is a distinct event from the
	// administrator's later decision. Never infer a decision from current state.
	if rec.Outcome == "success" {
		switch rec.Action {
		case "share_approve":
			view.Title, view.Result = "共享应用申请", "已批准"
		case "share_reject":
			view.Title, view.Result = "共享应用申请", "已拒绝"
		case "share_cancel":
			view.Title, view.Result = "共享应用申请", "已撤回"
		case "purpose_request", "share_request":
			view.Result = "已提交"
		case "purpose_approve":
			view.Title, view.Result = "用途变更申请", "已批准"
		case "purpose_reject":
			view.Title, view.Result = "用途变更申请", "已拒绝"
		case "purpose_cancel":
			view.Title, view.Result = "用途变更申请", "已撤回"
		}
	}
	if rec.PostCommitError {
		view.Detail = "操作已生效，但后续保存失败。"
	}
	if rec.TokenID != "" {
		bit := "访问令牌 " + rec.TokenID
		if view.Detail != "" {
			view.Detail = view.Detail + "（" + bit + "）"
		} else {
			view.Detail = bit
		}
	}
	return view
}

func (s *Server) auditName(id, prefix string) string {
	if id == "" {
		return ""
	}
	switch prefix {
	case "dev_":
		for _, d := range s.st.Devices() {
			if d.ID == id {
				return d.Name
			}
		}
		return "已不在列表中的设备"
	case "svc_":
		for _, svc := range s.st.Services() {
			if svc.ID == id {
				return svc.Name
			}
		}
		return "已不在列表中的应用"
	default:
		return ""
	}
}

func ptrTime(t time.Time) *time.Time {
	t = t.UTC()
	return &t
}

func auditActionLabel(action string) string {
	switch action {
	case "login":
		return "登录"
	case "logout":
		return "退出登录"
	case "password_update":
		return "修改密码"
	case "device_create":
		return "添加设备"
	case "share_request":
		return "申请共享应用"
	case "share_cancel":
		return "撤回共享申请"
	case "share_approve":
		return "批准共享应用"
	case "share_reject":
		return "拒绝共享应用"
	case "share_decide":
		return "审批共享应用"
	case "share_stop":
		return "停止共享应用"
	case "purpose_request":
		return "申请更改用途"
	case "purpose_cancel":
		return "撤回用途申请"
	case "purpose_decide":
		return "审批用途申请"
	case "purpose_approve":
		return "批准更改用途"
	case "purpose_reject":
		return "拒绝更改用途"
	case "device_rename":
		return "修改设备名称"
	case "device_revoke":
		return "撤销设备"
	case "device_delete":
		return "删除设备"
	case "service_create":
		return "添加家里的应用"
	case "service_update":
		return "修改家里的应用"
	case "service_delete":
		return "删除家里的应用"
	case "grant_add":
		return "允许访问应用"
	case "grant_remove":
		return "取消访问应用"
	case "folder_propose":
		return "建议共享文件夹"
	case "folder_confirm":
		return "批准共享文件夹"
	case "folder_reject":
		return "拒绝共享文件夹"
	case "folder_create":
		return "添加共享文件夹"
	case "folder_delete":
		return "移除共享文件夹"
	case "folder_write":
		return "写入共享文件"
	case "folder_mkdir":
		return "新建共享子目录"
	case "folder_remove":
		return "删除共享文件或空目录"
	case "settings_update":
		return "修改连接设置"
	case "update_upload":
		return "上传客户端更新"
	case "update_publish":
		return "发布客户端更新"
	case "update_stop":
		return "停止分发客户端更新"
	case "claim_create":
		return "出示邀请"
	case "claim_deliver":
		return "接受邀请"
	case "claim_revoke":
		return "撤销邀请"
	case "token_create":
		return "创建访问令牌"
	case "token_revoke":
		return "撤销访问令牌"
	case "token_read_devices":
		return "读取设备列表"
	case "token_read_audit":
		return "读取操作记录"
	case "token_interfaces":
		return "查看助手接口清单"
	case "token_service_status":
		return "查询电脑服务状态"
	case "token_dashboard_snapshot":
		return "获取看板快照"
	case "token_read_services":
		return "读取应用列表"
	case "token_read_grants":
		return "读取授权"
	case "token_set_control":
		return "更改令牌控制权限"
	case "token_permissions":
		return "编辑助手权限"
	case "access_denied":
		return "访问被拒绝"
	case "rate_limit":
		return "触发次数限制"
	case "dial_failed":
		return "连接家里的应用失败"
	case "flow_limit":
		return "连接次数过多"
	case "dns_rate_limit":
		return "域名查询过于频繁"
	default:
		return "其他操作"
	}
}

func auditOutcomeLabel(outcome string) string {
	switch outcome {
	case "success":
		return "成功"
	case "failure":
		return "失败"
	case "denied":
		return "未成功"
	case "uncertain":
		return "结果不确定"
	default:
		return ""
	}
}

func auditConnectionReasonLabel(reason string) string {
	switch reason {
	case "normal":
		return "正常结束"
	case "policy_changed":
		return "权限变更后中断"
	case "shutdown":
		return "服务停止时中断"
	case "idle":
		return "空闲后结束"
	case "error":
		return "连接出错"
	default:
		return "已结束"
	}
}

func auditTrafficDetail(up, down, ms uint64) string {
	parts := []string{"发送 " + formatDataSize(up), "接收 " + formatDataSize(down)}
	if ms > 0 {
		parts = append(parts, "时长 "+formatDurationMillis(ms))
	}
	return strings.Join(parts, " · ")
}

func formatDataSize(n uint64) string {
	switch {
	case n < 1000:
		return strconv.FormatUint(n, 10) + " 字节"
	case n < 1000*1000:
		return strconv.FormatFloat(float64(n)/1000, 'f', 1, 64) + " KB"
	default:
		return strconv.FormatFloat(float64(n)/1000/1000, 'f', 1, 64) + " MB"
	}
}

func formatDurationMillis(ms uint64) string {
	if ms < 1000 {
		return strconv.FormatUint(ms, 10) + " 毫秒"
	}
	sec := float64(ms) / 1000
	if sec < 60 {
		return strconv.FormatFloat(sec, 'f', 1, 64) + " 秒"
	}
	return strconv.FormatFloat(sec/60, 'f', 1, 64) + " 分钟"
}

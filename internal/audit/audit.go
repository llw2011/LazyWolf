// Package audit writes fixed-schema security and connection records to separate
// JSONL files. Callers must hold the application's data-directory instance
// lock for the entire lifetime of Logger. Writes are synchronous; callers on
// critical paths should use a bounded, nonblocking queue and expose losses.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lazywolf/internal/paths"
)

const MaxFileBytes int64 = 10 * 1024 * 1024
const Backups = 3

type Actor string

const (
	ActorConsole Actor = "console"
	ActorDevice  Actor = "device"
	ActorClaim   Actor = "claim"
	ActorAgent   Actor = "agent"
	ActorEngine  Actor = "engine"
	ActorSystem  Actor = "system"
)

type Outcome string

const (
	OutcomeSuccess   Outcome = "success"
	OutcomeFailure   Outcome = "failure"
	OutcomeDenied    Outcome = "denied"
	OutcomeUncertain Outcome = "uncertain"
)

type Action string

const (
	ActionLogin                  Action = "login"
	ActionLogout                 Action = "logout"
	ActionPasswordUpdate         Action = "password_update"
	ActionDeviceCreate           Action = "device_create"
	ActionShareRequest           Action = "share_request"
	ActionShareCancel            Action = "share_cancel"
	ActionShareStop              Action = "share_stop"
	ActionShareApprove           Action = "share_approve"
	ActionShareReject            Action = "share_reject"
	ActionShareDecide            Action = "share_decide"
	ActionPurposeRequest         Action = "purpose_request"
	ActionPurposeCancel          Action = "purpose_cancel"
	ActionPurposeApprove         Action = "purpose_approve"
	ActionPurposeReject          Action = "purpose_reject"
	ActionPurposeDecide          Action = "purpose_decide"
	ActionDeviceRename           Action = "device_rename"
	ActionDeviceRevoke           Action = "device_revoke"
	ActionDeviceDelete           Action = "device_delete"
	ActionServiceCreate          Action = "service_create"
	ActionServiceUpdate          Action = "service_update"
	ActionServiceDelete          Action = "service_delete"
	ActionGrantAdd               Action = "grant_add"
	ActionGrantRemove            Action = "grant_remove"
	ActionSettingsUpdate         Action = "settings_update"
	ActionClaimCreate            Action = "claim_create"
	ActionClaimDeliver           Action = "claim_deliver"
	ActionClaimRevoke            Action = "claim_revoke"
	ActionTokenCreate            Action = "token_create"
	ActionTokenRevoke            Action = "token_revoke"
	ActionTokenSetControl        Action = "token_set_control"
	ActionTokenPermissions       Action = "token_permissions"
	ActionTokenReadDevices       Action = "token_read_devices"
	ActionTokenReadAudit         Action = "token_read_audit"
	ActionTokenReadServices      Action = "token_read_services"
	ActionTokenInterfaces        Action = "token_interfaces"
	ActionTokenServiceStatus     Action = "token_service_status"
	ActionTokenDashboardSnapshot Action = "token_dashboard_snapshot"
	ActionTokenReadGrants        Action = "token_read_grants"
	ActionFolderPropose          Action = "folder_propose"
	ActionFolderConfirm          Action = "folder_confirm"
	ActionFolderReject           Action = "folder_reject"
	ActionFolderCreate           Action = "folder_create"
	ActionFolderDelete           Action = "folder_delete"
	ActionFolderWrite            Action = "folder_write"
	ActionFolderMkdir            Action = "folder_mkdir"
	ActionFolderRemove           Action = "folder_remove"
	ActionUpdatePublish          Action = "update_publish"
	ActionUpdateUpload           Action = "update_upload"
	ActionUpdateStop             Action = "update_stop"
	ActionAccessDenied           Action = "access_denied"
	ActionRateLimit              Action = "rate_limit"
	ActionDialFailed             Action = "dial_failed"
	ActionFlowLimit              Action = "flow_limit"
	ActionDNSRateLimit           Action = "dns_rate_limit"
)

type Protocol string

const (
	ProtocolTCP  Protocol = "tcp"
	ProtocolUDP  Protocol = "udp"
	ProtocolHTTP Protocol = "http"
	ProtocolDNS  Protocol = "dns"
)

type Reason string

const (
	ReasonNormal        Reason = "normal"
	ReasonPolicyChanged Reason = "policy_changed"
	ReasonShutdown      Reason = "shutdown"
	ReasonIdle          Reason = "idle"
	ReasonError         Reason = "error"
	ReasonUnspecified   Reason = "unspecified"
)

// AuditReason describes why an engine access attempt was denied. It is
// deliberately distinct from a connection's closure reason and never accepts
// request-derived text. Empty means that the producer does not know a cause.
type AuditReason string

const (
	AuditReasonUnknownDevice AuditReason = "unknown_device"
	AuditReasonNoAddress     AuditReason = "no_address"
	AuditReasonNoService     AuditReason = "no_service"
	AuditReasonNotGranted    AuditReason = "not_granted"
	AuditReasonPolicyChanged AuditReason = "policy_changed"
)

// AuditEvent deliberately excludes human-supplied text and credentials.
// IDs, when present, must be the canonical generated IDs from the store.
type AuditEvent struct {
	Time      time.Time `json:"-"`
	Actor     Actor     `json:"actor"`
	Action    Action    `json:"action"`
	Outcome   Outcome   `json:"outcome"`
	DeviceID  string    `json:"device_id,omitempty"`
	ServiceID string    `json:"service_id,omitempty"`
	ClaimID   string    `json:"claim_id,omitempty"`
	// TokenID is the public access-token id (atk_...), never the secret or hash.
	TokenID  string      `json:"token_id,omitempty"`
	Protocol Protocol    `json:"protocol,omitempty"`
	Reason   AuditReason `json:"reason,omitempty"`
	// The state mutation succeeded but a subsequent persistence step failed.
	// Never includes the underlying error or other free text.
	PostCommitError bool `json:"post_commit_error,omitempty"`
}
type ConnectionEvent struct {
	Time           time.Time `json:"-"`
	DeviceID       string    `json:"device_id"`
	ServiceID      string    `json:"service_id,omitempty"`
	Protocol       Protocol  `json:"protocol"`
	Reason         Reason    `json:"reason"`
	BytesUp        uint64    `json:"bytes_up"`
	BytesDown      uint64    `json:"bytes_down"`
	DurationMillis uint64    `json:"duration_ms"`
}

var ErrInvalid = errors.New("invalid audit event")
var ErrClosed = errors.New("audit logger is closed")

type stream struct {
	name string
	f    *os.File
	size int64
}
type Logger struct {
	mu      sync.Mutex
	dir     string
	streams [2]stream
	limit   int64
	closed  bool
	err     error
}

// Open requires an existing restricted directory. It does not repair existing
// log ACLs: unsafe files are rejected, preserving both their content and ACL.
// A single externally locked process must own all log files and their backups.
func Open(dir string) (*Logger, error) { return open(dir, MaxFileBytes) }
func open(dir string, limit int64) (*Logger, error) {
	if limit <= 0 {
		return nil, errors.New("invalid audit rotation limit")
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("audit directory: %w", err)
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("unsafe audit directory")
	}
	if err := rejectReparse(dir); err != nil {
		return nil, err
	}
	if err := rejectUntrustedOwner(dir); err != nil {
		return nil, err
	}
	ok, detail, err := paths.CheckRestricted(dir)
	if err != nil {
		return nil, fmt.Errorf("check audit directory ACL: %w", err)
	}
	if !ok {
		if detail == "" {
			return nil, errors.New("audit directory ACL is not restricted")
		}
		return nil, fmt.Errorf("audit directory ACL is not restricted: %s", detail)
	}
	l := &Logger{dir: dir, limit: limit, streams: [2]stream{{name: "audit.jsonl"}, {name: "conn.jsonl"}}}
	// Preflight all existing files before creating or modifying either stream.
	for i := range l.streams {
		if err := l.checkFiles(&l.streams[i]); err != nil {
			return nil, err
		}
	}
	for i := range l.streams {
		if err := l.openStream(&l.streams[i]); err != nil {
			for j := 0; j < i; j++ {
				_ = l.streams[j].f.Close()
			}
			return nil, err
		}
	}
	return l, nil
}

func validID(id, prefix string) bool {
	if id == "" {
		return true
	}
	if len(id) != len(prefix)+16 || !strings.HasPrefix(id, prefix) {
		return false
	}
	for _, c := range id[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func (e AuditEvent) valid() bool {
	if e.PostCommitError && e.Outcome != OutcomeSuccess {
		return false
	}
	switch e.Actor {
	case ActorDevice, ActorConsole, ActorClaim, ActorAgent, ActorEngine, ActorSystem:
	default:
		return false
	}
	switch e.Outcome {
	case OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUncertain:
	default:
		return false
	}
	switch e.Action {
	case ActionShareRequest, ActionShareCancel, ActionShareStop, ActionShareApprove, ActionShareReject, ActionShareDecide,
		ActionPurposeRequest, ActionPurposeCancel, ActionPurposeApprove, ActionPurposeReject, ActionPurposeDecide, ActionLogin, ActionLogout, ActionPasswordUpdate, ActionDeviceCreate, ActionDeviceRename, ActionDeviceRevoke, ActionDeviceDelete,
		ActionServiceCreate, ActionServiceUpdate, ActionServiceDelete, ActionGrantAdd, ActionGrantRemove,
		ActionFolderPropose, ActionFolderConfirm, ActionFolderReject, ActionFolderCreate,
		ActionFolderDelete, ActionFolderWrite, ActionFolderMkdir, ActionFolderRemove,
		ActionTokenInterfaces,
		ActionTokenServiceStatus, ActionTokenDashboardSnapshot,
		ActionSettingsUpdate, ActionClaimCreate, ActionClaimDeliver, ActionClaimRevoke, ActionTokenCreate, ActionTokenRevoke, ActionTokenSetControl, ActionTokenPermissions, ActionTokenReadDevices, ActionTokenReadAudit, ActionTokenReadServices, ActionTokenReadGrants, ActionAccessDenied, ActionRateLimit,
		ActionDialFailed, ActionFlowLimit, ActionDNSRateLimit, ActionUpdatePublish, ActionUpdateUpload, ActionUpdateStop:
	default:
		return false
	}
	switch e.Protocol {
	case "", ProtocolTCP, ProtocolUDP, ProtocolHTTP, ProtocolDNS:
	default:
		return false
	}
	switch e.Reason {
	case "", AuditReasonUnknownDevice, AuditReasonNoAddress, AuditReasonNoService, AuditReasonNotGranted, AuditReasonPolicyChanged:
	default:
		return false
	}
	return validID(e.DeviceID, "dev_") && validID(e.ServiceID, "svc_") && validID(e.ClaimID, "clm_") && validID(e.TokenID, "atk_")
}
func (e ConnectionEvent) valid() bool {
	if e.DeviceID == "" || !validID(e.DeviceID, "dev_") || !validID(e.ServiceID, "svc_") {
		return false
	}
	switch e.Protocol {
	case ProtocolTCP, ProtocolUDP:
	case ProtocolHTTP:
		if e.ServiceID == "" {
			return false
		}
	case ProtocolDNS:
	default:
		return false
	}
	switch e.Reason {
	case ReasonNormal, ReasonPolicyChanged, ReasonShutdown, ReasonIdle, ReasonError, ReasonUnspecified:
	default:
		return false
	}
	return true
}
func (l *Logger) WriteAudit(e AuditEvent) error {
	if !e.valid() {
		return ErrInvalid
	}
	return l.write(0, e, e.Time)
}
func (l *Logger) WriteConnection(e ConnectionEvent) error {
	if !e.valid() {
		return ErrInvalid
	}
	return l.write(1, e, e.Time)
}
func (l *Logger) write(index int, event any, eventTime time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	if l.err != nil {
		return l.err
	}
	// Embedded structs yield a fixed top-level schema; there is no arbitrary map.
	if eventTime.IsZero() {
		eventTime = time.Now()
	}
	record := struct {
		Time  time.Time `json:"time"`
		Event any       `json:"event"`
	}{eventTime.UTC(), event}
	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	line = append(line, '\n')
	s := &l.streams[index]
	if int64(len(line)) > l.limit {
		return errors.New("audit record exceeds rotation limit")
	}
	if s.size+int64(len(line)) > l.limit {
		if err := l.rotate(s); err != nil {
			l.err = fmt.Errorf("rotate %s: %w", s.name, err)
			return l.err
		}
	}
	n, err := s.f.Write(line)
	if err == nil && n != len(line) {
		err = errors.New("short write")
	}
	if err == nil {
		err = s.f.Sync()
	}
	if err != nil {
		l.err = fmt.Errorf("write %s: %w", s.name, err)
		return l.err
	}
	s.size += int64(n)
	return nil
}

func (l *Logger) checkFiles(s *stream) error {
	for i := 0; i <= Backups; i++ {
		name := filepath.Join(l.dir, s.name)
		if i != 0 {
			name += fmt.Sprintf(".%d", i)
		}
		fi, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect audit file: %w", err)
		}
		if !fi.Mode().IsRegular() {
			return errors.New("audit file is not regular")
		}
		// Preserve abnormal pre-existing files rather than rotating or deleting
		// them under a false claim that the configured bound is satisfied.
		if fi.Size() > l.limit {
			return errors.New("existing audit file exceeds rotation limit")
		}
		if err := rejectReparse(name); err != nil {
			return err
		}
		if err := rejectUntrustedOwner(name); err != nil {
			return err
		}
		if err := rejectHardlinks(name); err != nil {
			return err
		}
		ok, _, err := paths.CheckRestricted(name)
		if err != nil {
			return fmt.Errorf("check audit file ACL: %w", err)
		}
		if !ok {
			return errors.New("audit file ACL is not restricted")
		}
	}
	return nil
}
func (l *Logger) openStream(s *stream) error {
	name := filepath.Join(l.dir, s.name)
	_, statErr := os.Lstat(name)
	created := errors.Is(statErr, os.ErrNotExist)
	flags := os.O_RDWR | os.O_APPEND
	if created {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(name, flags, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", s.name, err)
	}
	fail := func(err error) error { _ = f.Close(); return err }
	if created {
		if err := paths.Restrict(name); err != nil {
			return fail(fmt.Errorf("restrict new audit file: %w", err))
		}
	}
	if err := l.checkFiles(s); err != nil {
		return fail(err)
	}
	fi, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if fi.Size() > 0 {
		var last [1]byte
		if _, err := f.ReadAt(last[:], fi.Size()-1); err != nil {
			return fail(err)
		}
		if last[0] != '\n' {
			return fail(errors.New("audit file has an incomplete final record"))
		}
	}
	s.f = f
	s.size = fi.Size()
	return nil
}
func (l *Logger) rotate(s *stream) error {
	if err := l.checkFiles(s); err != nil {
		return err
	}
	if err := s.f.Close(); err != nil {
		return err
	}
	s.f = nil
	base := filepath.Join(l.dir, s.name)
	last := fmt.Sprintf("%s.%d", base, Backups)
	if err := os.Remove(last); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for i := Backups - 1; i >= 1; i-- {
		from, to := fmt.Sprintf("%s.%d", base, i), fmt.Sprintf("%s.%d", base, i+1)
		if err := os.Rename(from, to); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(base, base+".1"); err != nil {
		return err
	}
	return l.openStream(s)
}

// Close flushes and closes both files and reports any previous write failure.
// Calling Close again returns the same result.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return l.err
	}
	l.closed = true
	for i := range l.streams {
		f := l.streams[i].f
		if f == nil {
			continue
		}
		l.err = errors.Join(l.err, f.Sync(), f.Close())
	}
	return l.err
}

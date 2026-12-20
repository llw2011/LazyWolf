// Package store is LazyWolf's source of truth. It keeps two files in the
// data directory:
//
//   - state.json: public data only (settings, devices with public keys,
//     services, grants, and the server public key).
//   - secrets.dpapi: the server private key and per-device PSKs, as JSON
//     sealed with DPAPI (local machine) by package secret so a LocalSystem service can open it. See secrets.go.
//
// Design notes:
//   - There is deliberately no field for any client private key: the server
//     never stores them.
//   - Every mutation works on copies, is validated as a whole, written
//     atomically (temp file + fsync + rename) and only then becomes visible.
//     Each file keeps exactly one previous copy (*.bak).
//   - Two files cannot be replaced atomically together, so the write order
//     is chosen so that a crash between the two writes only ever leaves an
//     orphan PSK (harmless, removed on the next start), never a live device
//     without its PSK. See commit.
//   - The server key is generated exactly once. Any doubt about it (secrets
//     unreadable, missing, or not matching the recorded public key) stops
//     startup instead of regenerating, because a new key invalidates every
//     issued client config.
//   - A corrupt or unknown-version file is reported and never overwritten.
//     The one older version still read (v2) is migrated on Open, with the
//     original kept as state.json.bak (see SchemaVersion).
package store

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
)

// File names inside the data directory.
const (
	FileName   = "state.json"
	BackupName = "state.json.bak"
)

// SchemaVersion is the state.json schema written by this build.
//
// v2 moved the PSKs out of state.json into secrets.dpapi and added
// server_public_key. v1 files are refused, not migrated: v1 only ever
// existed in development builds (no installation holds real v1 data), and
// a migration path would be untested code whose only job is handling
// plaintext PSKs.
//
// v3 added the optional per-service login_protect. v2 files are migrated
// on Open: v2 is a strict subset of v3 (no field removed or renamed, the
// new one is optional and absent means "auto"), no secrets are involved,
// so the migration only bumps the version; the v2 file is kept as
// state.json.bak. Refusing instead would force deleting state.json, and
// with it every enrolled device, for no safety gain.
//
// v4 added the claims list and settings.endpoint / claim_ttl_minutes
// (one-time config delivery, plan section 5.2/5.3). v2 and v3 files are
// migrated the same way: no field is removed or renamed, the TTL gets its
// default and the claims list starts empty. A v2/v3 file that already
// carries any v4 field is refused as corrupt rather than guessed at.
//
// v5 added deleted_devices: tombstones of devices removed with
// DeleteDevice (only revoked ones can be), keeping their tunnel IP and
// public key so neither is ever handed out or accepted again. Older files
// are migrated the same way (the list starts empty); one that already
// carries deleted_devices is refused as corrupt. Builds before v5 refuse
// a v5 file ("newer than this build supports") instead of dropping the
// tombstones.
//
// v6 added agent_tokens: hashed, revocable console-issued credentials
// for cloud agents. Older files are migrated the same way (the list
// starts empty); one that already carries agent_tokens is refused as
// corrupt. Builds before v6 refuse a v6 file instead of dropping the
// tokens.
//
// v7 added optional device_ids / service_ids allowlists on control
// tokens. Empty or omitted lists mean unrestricted (the v6 behavior).
// Older files are migrated the same way; a v6 file that already
// carries allowlists is refused as corrupt. Builds before v7 refuse a
// v7 file instead of dropping the limits.
//
// Schema v8 adds authorized folder apps (Service.Kind == folder plus
// folder device/root fields) and pending folder_proposals. A v7 file
// that already carries those fields is refused as corrupt. Builds
// before v8 refuse a v8 file via DisallowUnknownFields instead of
// dropping the apps. Rolling a pre-v8 binary back over a v8 state
// also needs the matching pre-migration state backup.
//
// Optional http_compat is omitted while false, so opening a current
// file does not rewrite it. Older strict readers refuse the field when
// true. Disable the mode using a supporting build before rolling its
// binary back; do not restore an old state snapshot over newer user changes.
// v12 binds an invitation to a device purpose and records pending changes.
// Legacy grants are preserved without inferring a purpose from the network.
// Independent agent policies use v12-safe references (see agent_compat.go).
const SchemaVersion = 12

// DefaultRelayListen is used when explicitly enabling the embedded relay.
const DefaultRelayListen = "0.0.0.0:9443"

// migrationAdds names what migrating from schema version from adds.
func migrationAdds(from int) string {
	var adds []string
	if from < 3 {
		adds = append(adds, "per-service login_protect")
	}
	if from < 4 {
		adds = append(adds, "claims, endpoint and claim TTL")
	}
	if from < 5 {
		adds = append(adds, "deleted-device tombstones")
	}
	if from < 6 {
		adds = append(adds, "agent access tokens")
	}
	if from < 7 {
		adds = append(adds, "control-token device and service allowlists")
	}
	if from < 8 {
		adds = append(adds, "authorized folder apps")
	}
	if from < 9 {
		adds = append(adds, "relay mode and listen settings")
	}
	if from < 11 {
		adds = append(adds, "connect path (direct or enhanced)")
	}
	if from < 12 {
		adds = append(adds, "invitation purpose and approvals")
	}
	return strings.Join(adds, ", ")
}

// Errors returned by the store. Use errors.Is.
var (
	ErrCorrupt      = errors.New("state file is corrupt")
	ErrSchema       = errors.New("unsupported state schema")
	ErrSecrets      = errors.New("secrets unusable")
	ErrNotFound     = errors.New("not found")
	ErrInvalid      = errors.New("invalid")
	ErrInconsistent = errors.New("device has no PSK in secrets.dpapi")
	ErrNotRevoked   = errors.New("device is not revoked")
)

// DeviceStatus is a device lifecycle state.
type DeviceStatus string

const (
	StatusPending DeviceStatus = "pending" // created with a PSK, config not yet delivered
	StatusActive  DeviceStatus = "active"  // public key set, may connect
	StatusRevoked DeviceStatus = "revoked" // record kept, never authorized
)

// Proto is a service transport protocol.
type Proto string

const (
	TCP Proto = "tcp"
	UDP Proto = "udp"
)

// Device is a WireGuard peer. There is no private key field, by design,
// and its PSK lives in secrets.dpapi (see Store.DevicePSK).
type Device struct {
	Purpose        string                       `json:"purpose"`
	PurposeRequest devicecatalog.PurposeRequest `json:"purpose_request,omitzero"`
	PurposeResult  string                       `json:"purpose_result,omitempty"`
	ID             string                       `json:"id"`
	Name           string                       `json:"name"`
	TunnelIP       netip.Prefix                 `json:"tunnel_ip"` // 10.66.66.x/32
	PublicKey      string                       `json:"public_key,omitempty"`
	Status         DeviceStatus                 `json:"status"`
	CreatedAt      time.Time                    `json:"created_at"`
	RevokedAt      *time.Time                   `json:"revoked_at,omitempty"`
}

// DeletedDevice is the tombstone of a device removed with DeleteDevice.
// It keeps what must never be reused: the tunnel IP (a deleted device's
// address stays retired, exactly like a revoked one's, so logs and old
// configs never point at a different device) and the public key (never
// accepted for another device). Schema v5.
type DeletedDevice struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	TunnelIP  netip.Prefix `json:"tunnel_ip"`
	PublicKey string       `json:"public_key,omitempty"` // empty if it was never activated
	DeletedAt time.Time    `json:"deleted_at"`
}

// Service is a target reachable through its in-tunnel virtual address.
type Service struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"` // optional plain-language summary shown to clients
	VirtualIP   netip.Addr `json:"virtual_ip"`            // 10.66.67.x
	Port        uint16     `json:"port"`
	Proto       Proto      `json:"proto"`
	TargetHost  string     `json:"target_host"`
	TargetPort  uint16     `json:"target_port"`
	// HTTPCompat explicitly selects an HTTP reverse proxy on this TCP
	// service. The default remains an opaque TCP/UDP forwarder. Omitting
	// false preserves old state files; older readers reject a true field.
	HTTPCompat bool `json:"http_compat,omitempty"`
	// LoginProtect selects the strict new-connection rate limit (plan
	// section 3.7): true = always, false = never, nil = auto (on for a
	// target on this host whose TargetPort is in LoginPorts). Schema v3.
	LoginProtect *bool `json:"login_protect,omitempty"`
	// Only an empty Kind is a forwarded TCP/UDP service. Other kinds
	// require dedicated protocols and never permit raw port access.
	Kind string `json:"kind,omitempty"`
	// FolderDeviceID and FolderRoot are set only for KindFolder.
	// FolderRoot is the authorized directory on that device.
	FolderDeviceID string `json:"folder_device_id,omitempty"`
	FolderRoot     string `json:"folder_root,omitempty"`
	// Only the home browser consumes these. The virtual catalog port stays
	// at 80, independently of the target scheme and port. Old HTTP records
	// retain the same JSON (including their administrator approval keys).
	BrowserHTTPS        bool   `json:"browser_https,omitempty"`
	BrowserCertSHA256   string `json:"browser_cert_sha256,omitempty"`   // DER leaf certificate, not the console's SPKI
	BrowserAllowExpired bool   `json:"browser_allow_expired,omitempty"` // applies only to this exact certificate
}

// KindFolder marks a Service as an authorized folder app (schema v8).
const KindFolder = "folder"

// IsFolder reports whether sv is an authorized folder app, not a
// mesh-forwarded service.
func (sv Service) IsFolder() bool { return sv.Kind == KindFolder }

// LoginPorts are the target ports treated as login services when
// LoginProtect is unset and the target is this host: SSH 22, RDP 3389,
// VNC 5900, WinRM 5985 (HTTP) and 5986 (HTTPS). The target port is the
// one that counts (the real port dialed), not the exposed Port.
var LoginPorts = []uint16{22, 3389, 5900, 5985, 5986}

// LoginProtected reports whether sv gets the strict rate limit; local
// tells whether its target is this host (decided by the engine).
// auto is true when the answer comes from LoginPorts, not LoginProtect.
func (sv Service) LoginProtected(local bool) (on, auto bool) {
	if sv.LoginProtect != nil {
		return *sv.LoginProtect, false
	}
	return local && slices.Contains(LoginPorts, sv.TargetPort), true
}

func (sv Service) clone() Service {
	if sv.LoginProtect != nil {
		v := *sv.LoginProtect
		sv.LoginProtect = &v
	}
	return sv
}

// Bool returns a pointer to v, for Service.LoginProtect.
func Bool(v bool) *bool { return &v }

// Grant allows one device to reach one service.
type Grant struct {
	DeviceID  string `json:"device_id"`
	ServiceID string `json:"service_id"`
}

// Settings are server-wide parameters.
type Settings struct {
	ListenPort  uint16       `json:"listen_port"`
	MTU         int          `json:"mtu"`
	DeviceCIDR  netip.Prefix `json:"device_cidr"`
	ServiceCIDR netip.Prefix `json:"service_cidr"`
	// Endpoint is the host:port written into delivered client configs
	// (the address devices reach this server's WireGuard port at, e.g. a
	// public DNS name with a forwarded port). Empty until the admin sets
	// it; no claim can be created without it. Schema v4; applies at once.
	Endpoint string `json:"endpoint,omitempty"`
	// ClaimTTLMinutes is how long a new claim stays open. Schema v4;
	// applies to claims created after a change.
	ClaimTTLMinutes int `json:"claim_ttl_minutes"`
	// RelayMode selects the hub relay: "off", "embedded"
	// (TLS entry in this process), or "external" (separate relay).
	// Schema v9. Empty and off both leave the listener closed.
	RelayMode string `json:"relay_mode,omitempty"`
	// RelayListen is the embedded TLS listen address (host:port). Empty
	// keeps the embedded TLS port off even when RelayMode is embedded.
	// Schema v9; applies after restart. Console enable fills
	// DefaultRelayListen when this is empty.
	RelayListen string `json:"relay_listen,omitempty"`
	// RelayURL is the external relay address devices dial (host:port).
	// Schema v9; used when RelayMode is external.
	RelayURL string `json:"relay_url,omitempty"`
	// RelaySPKISHA256 pins the relay TLS certificate (64 hex). Schema v9.
	RelaySPKISHA256 string `json:"relay_spki_sha256,omitempty"`
	// ConnectPath is the mode devices use: "direct" (default) or "enhanced"
	// (device mutual access with device-to-device UDP hole punch when NAT
	// allows, otherwise encrypted traffic through the server hub and/or
	// TLS relay). Schema v11; empty means direct.
	// Devices learn the current value on each connect (device catalog), not only
	// from a new invite.
	ConnectPath string `json:"connect_path,omitempty"`
}

// DefaultSettings returns the built-in defaults.
// Connect path values for Settings.ConnectPath.
const (
	ConnectPathDirect   = "direct"
	ConnectPathEnhanced = "enhanced"
)

// NormConnectPath maps empty to direct; unknown values stay as given for validate.
func NormConnectPath(s string) string {
	switch strings.TrimSpace(s) {
	case "", ConnectPathDirect:
		return ConnectPathDirect
	case ConnectPathEnhanced:
		return ConnectPathEnhanced
	default:
		return strings.TrimSpace(s)
	}
}

func DefaultSettings() Settings {
	return Settings{
		ListenPort:      51888,
		MTU:             1412,
		DeviceCIDR:      netip.MustParsePrefix("10.66.66.0/24"),
		ServiceCIDR:     netip.MustParsePrefix("10.66.67.0/24"),
		ClaimTTLMinutes: DefaultClaimTTLMinutes,
		RelayMode:       "off",
		ConnectPath:     ConnectPathDirect,
	}
}

// State is the whole persisted public document (state.json).
type State struct {
	Version int `json:"version"`
	// ServerPublicKey is recorded so a lost or swapped secrets.dpapi is
	// detected instead of silently replaced.
	ServerPublicKey string    `json:"server_public_key"`
	Settings        Settings  `json:"settings"`
	Devices         []Device  `json:"devices"`
	Services        []Service `json:"services"`
	Grants          []Grant   `json:"grants"`
	Claims          []Claim   `json:"claims"` // schema v4
	// DeletedDevices are tombstones (schema v5, see DeletedDevice).
	DeletedDevices []DeletedDevice `json:"deleted_devices"`
	// AgentTokens are hashed access tokens for cloud agents (schema v6;
	// optional device/service allowlists are schema v7).
	AgentTokens []AgentToken `json:"agent_tokens"`
	// FolderProposals are agent-requested folder apps waiting for
	// console confirmation (schema v8). They are not live apps.
	FolderProposals []FolderProposal `json:"folder_proposals"`
	shareQueue      []ShareRequest   // auxiliary, not part of the v12 wire format
}

// FolderProposal is a pending request to create an authorized folder app.
type FolderProposal struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	DeviceID  string    `json:"device_id"`
	Root      string    `json:"root"`
	TokenID   string    `json:"token_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func (st State) clone() State {
	c := st
	c.Devices = slices.Clone(st.Devices)
	c.Services = cloneServices(st.Services)
	c.Grants = slices.Clone(st.Grants)
	if c.Devices == nil {
		c.Devices = []Device{}
	}
	if c.Services == nil {
		c.Services = []Service{}
	}
	if c.Grants == nil {
		c.Grants = []Grant{}
	}
	c.Claims = slices.Clone(st.Claims)
	if c.Claims == nil {
		c.Claims = []Claim{}
	}
	c.DeletedDevices = slices.Clone(st.DeletedDevices)
	if c.DeletedDevices == nil {
		c.DeletedDevices = []DeletedDevice{}
	}
	c.AgentTokens = cloneAgentTokens(st.AgentTokens)
	c.shareQueue = slices.Clone(st.shareQueue)
	c.FolderProposals = slices.Clone(st.FolderProposals)
	if c.FolderProposals == nil {
		c.FolderProposals = []FolderProposal{}
	}
	return c
}

// cloneServices deep-copies services (LoginProtect is a pointer).
func cloneServices(in []Service) []Service {
	if in == nil {
		return nil
	}
	out := make([]Service, len(in))
	for i, sv := range in {
		out[i] = sv.clone()
	}
	return out
}

// Store is a concurrency-safe handle on state.json and secrets.dpapi.
// The caller must hold the data directory's instance lock.
type Store struct {
	mu               sync.RWMutex
	dir              string
	st               State
	policyRefs       map[string]bool // immutable policies referenced by the last committed state
	sec              vault
	secDirty         bool            // secrets.dpapi on disk may still hold removed keys
	stateUncertain   bool            // state replacement outcome unknown; writes fail closed
	broken           map[string]bool // non-revoked devices without a PSK (see reconcile)
	warnings         []string
	now              func() time.Time
	gen              uint64                                // bumped by every publish; see Generation
	appSessions      map[string]int                        // live policy subscriptions, not persistent grants
	browserLevels    map[string]devicecatalog.BrowserLevel // last explicit, authenticated catalog declaration
	onBrowser        []func(string, devicecatalog.BrowserLevel)
	appGenerations   map[Grant]appGeneration          // uninterrupted proxy and direct grants
	appWatches       map[Grant]chan struct{}          // lazy, one per observed proxy generation
	dashboardWatches map[chan struct{}]dashboardWatch // one per in-flight agent snapshot
	onChange         []func()                         // see OnChange
	onShareQueue     []func()                         // pending-only changes, never a network policy change
}

// Open loads the data directory. On a fresh directory it generates the
// server key pair (secrets.dpapi first, then state.json). Otherwise it
// requires secrets.dpapi to decrypt and hold the private key matching
// state.json's server_public_key, and refuses to start if not. It then
// reconciles the two files (see reconcile); anything noteworthy is
// reported by Warnings.
func Open(dir string) (*Store, error) {
	s := &Store{dir: dir, now: time.Now, broken: map[string]bool{}}
	statePath, secPath := filepath.Join(dir, FileName), filepath.Join(dir, SecretsFile)
	stData, err := os.ReadFile(statePath)
	stateMissing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !stateMissing {
		return nil, fmt.Errorf("store: read %s: %w", statePath, err)
	}
	blob, err := os.ReadFile(secPath)
	secMissing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !secMissing {
		return nil, fmt.Errorf("store: read %s: %w", secPath, err)
	}
	if stateMissing {
		if err := s.initFresh(blob, secMissing); err != nil {
			return nil, err
		}
		return s, nil
	}

	st, fromVersion, err := decode(stData)
	if err != nil {
		return nil, fmt.Errorf("store: %s: %w (file left untouched; fix it or restore %s)", statePath, err, BackupName)
	}
	inline := slices.ContainsFunc(st.AgentTokens, func(t AgentToken) bool { return t.AppAccess != "" })
	s.policyRefs = policyRefs(st)
	retired, err := restorePolicies(dir, &st)
	if err != nil {
		return nil, fmt.Errorf("store: load agent permissions: %w", err)
	}
	if secMissing {
		return nil, fmt.Errorf("store: %w: %s records server public key %s but %s is missing. "+
			"Restore %s (or %s) from this machine; LazyWolf will not generate a new server key because that would invalidate every issued client config",
			ErrSecrets, FileName, st.ServerPublicKey, SecretsFile, SecretsFile, SecretsBackupName)
	}
	v, err := openVault(blob)
	if err != nil {
		return nil, fmt.Errorf("store: %s: %w. It can only be decrypted by the same Windows account on the same machine that wrote it "+
			"(another account, a reinstalled OS or a damaged file cannot open it). File left untouched; "+
			"LazyWolf will not generate a new server key because that would invalidate every issued client config", secPath, err)
	}
	if err := checkServerKey(&st, &v); err != nil {
		v.wipe()
		return nil, err
	}
	s.st, s.sec = st, v
	if n := st.suspendedAgentCount(s.now()); n > 0 {
		s.warnf("%d assistant(s) suspended; check the matching %s backup before restoring", n, agentPolicyDir)
	}
	if fromVersion != SchemaVersion {
		// Written only after the server key check passed, so a data dir
		// that cannot start is never rewritten.
		if err := s.saveState(s.st); err != nil {
			s.sec.wipe()
			return nil, fmt.Errorf("store: migrate %s from schema v%d to v%d: %w", statePath, fromVersion, SchemaVersion, err)
		}
		s.warnf("migrated %s from schema v%d to v%d (adds %s; the v%d file is kept as %s)",
			FileName, fromVersion, SchemaVersion, migrationAdds(fromVersion), fromVersion, BackupName)
	} else if inline || retired {
		// Convert inline development policies and retire stale approvals
		// on first verified open, even without subsequent edits.
		if err := s.saveState(s.st); err != nil {
			s.sec.wipe()
			return nil, fmt.Errorf("store: migrate assistant policies: %w", err)
		}
	}
	orphans, missing := reconcile(&s.st, &s.sec)
	if len(orphans) > 0 {
		s.warnf("removed %d orphan PSK(s) from %s (left by an interrupted add or revoke)", len(orphans), SecretsFile)
		if err := s.saveSecrets(&s.sec); err != nil {
			s.secDirty = true
			s.warnf("could not persist the orphan cleanup yet (retried on the next change): %v", err)
		}
	}
	for _, d := range missing {
		s.broken[d.ID] = true
		s.warnf("device %q (%s, %s) has no PSK in %s; no config will be issued for it until it is revoked and re-added", d.Name, d.ID, d.Status, SecretsFile)
	}
	s.loadShareQueue()
	// A reopened store may already have live LAN/VIP grants before the
	// first mutation or policy stream. Device publications start offline.
	s.refreshAppGenerationsLocked()
	return s, nil
}

// initFresh handles a missing state.json.
func (s *Store) initFresh(blob []byte, secMissing bool) error {
	if exists(filepath.Join(s.dir, BackupName)) {
		return fmt.Errorf("store: %s is missing but %s exists; refusing to start empty (restore the backup by hand)", FileName, BackupName)
	}
	var v vault
	adopted := false
	if !secMissing {
		// Only acceptable as the remnant of an interrupted first start:
		// a decryptable file holding just the server key. Anything else
		// means state.json was lost and must be restored, not recreated.
		var err error
		if v, err = openVault(blob); err != nil {
			return fmt.Errorf("store: %s is missing and %s cannot be opened: %w; refusing to start (restore %s or move both files away)", FileName, SecretsFile, err, BackupName)
		}
		if !v.hasServer || len(v.psks) > 0 {
			v.wipe()
			return fmt.Errorf("store: %w: %s is missing but %s holds device keys; refusing to start empty (restore %s by hand)", ErrSecrets, FileName, SecretsFile, BackupName)
		}
		adopted = true
	} else {
		if exists(filepath.Join(s.dir, SecretsBackupName)) {
			return fmt.Errorf("store: %w: %s is missing but %s exists; refusing to generate a new server key (restore the backup by hand)", ErrSecrets, SecretsFile, SecretsBackupName)
		}
		k, err := keys.NewPrivateKey()
		if err != nil {
			return err
		}
		v = vault{server: k, hasServer: true, psks: map[string]keys.PresharedKey{}}
	}
	pub, err := v.server.PublicKey()
	if err != nil {
		v.wipe()
		return fmt.Errorf("store: %w: server key: %v", ErrSecrets, err)
	}
	st := State{Version: SchemaVersion, ServerPublicKey: pub.String(), Settings: DefaultSettings()}.clone()
	if !adopted {
		// Secrets first: a crash before state.json is written leaves a
		// key-only secrets.dpapi, which the next start adopts (above).
		if err := s.saveSecrets(&v); err != nil {
			v.wipe()
			return err
		}
		if err := afterFirstWrite(SecretsFile); err != nil {
			v.wipe()
			return err
		}
	}
	if err := s.saveState(st); err != nil {
		v.wipe()
		return err
	}
	s.st, s.sec = st, v
	if adopted {
		s.warnf("adopted the server key from %s left by an interrupted first start", SecretsFile)
	} else {
		s.warnf("generated a new server key pair (first start)")
	}
	return nil
}

// checkServerKey enforces that secrets hold the private key for the public
// key recorded in state. It never repairs anything.
func checkServerKey(st *State, v *vault) error {
	if !v.hasServer {
		return fmt.Errorf("store: %w: %s has no server private key but %s records server public key %s; "+
			"restore the matching %s (LazyWolf will not generate a new key)", ErrSecrets, SecretsFile, FileName, st.ServerPublicKey, SecretsFile)
	}
	pub, err := v.server.PublicKey()
	if err != nil {
		return fmt.Errorf("store: %w: server private key: %v", ErrSecrets, err)
	}
	if pub.String() != st.ServerPublicKey {
		return fmt.Errorf("store: %w: the server private key in %s derives public key %s, but %s records %s; "+
			"the two files come from different installations or backups. Restore a matching pair (LazyWolf will not replace the key)",
			ErrSecrets, SecretsFile, pub, FileName, st.ServerPublicKey)
	}
	return nil
}

// reconcile compares state and secrets after a load. PSKs whose device is
// gone or revoked are orphans, removed from v (the caller persists).
// Non-revoked devices without a PSK are returned as missing; they are NOT
// auto-revoked or given a new PSK: revocation is irreversible (it burns the
// tunnel IP and public key), and a fresh PSK would silently break the
// config already on the device. The write order makes this state
// unreachable by a crash, so it means manual tampering or a mismatched
// backup restore, and the operator decides.
func reconcile(st *State, v *vault) (orphans []string, missing []Device) {
	live := map[string]bool{}
	for _, d := range st.Devices {
		if d.Status == StatusRevoked {
			continue
		}
		live[d.ID] = true
		if _, ok := v.psks[d.ID]; !ok {
			missing = append(missing, d)
		}
	}
	for id := range v.psks {
		if !live[id] {
			orphans = append(orphans, id)
		}
	}
	slices.Sort(orphans)
	for _, id := range orphans {
		v.del(id)
	}
	return orphans, missing
}

// decode parses, migrates and validates state.json. v2 and v3 files are
// migrated in memory to the current schema (see SchemaVersion);
// fromVersion reports the version on disk so Open can persist the
// migration.
func decode(data []byte) (st State, fromVersion int, err error) {
	st, err = decodeState(data)
	if err != nil {
		return State{}, 0, err
	}
	fromVersion = st.Version
	if err := migrate(&st); err != nil {
		return State{}, 0, err
	}
	if err := st.validate(); err != nil {
		return State{}, 0, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return st, fromVersion, nil
}

// migrate upgrades a decoded older state in place.
func migrate(st *State) error {
	if st.Version < 12 {
		for _, sv := range st.Services {
			if sv.hasBrowserTLS() {
				return fmt.Errorf("%w: unexpected browser TLS fields before v12", ErrCorrupt)
			}
		}
	}
	if st.Version < 5 {
		for _, sv := range st.Services {
			if sv.HTTPCompat {
				return fmt.Errorf("%w: HTTP compatibility is not defined by schema v%d", ErrCorrupt, st.Version)
			}
		}
	}
	if st.Version == 2 {
		for _, sv := range st.Services {
			if sv.LoginProtect != nil {
				return fmt.Errorf("%w: service %q has login_protect, which schema v2 does not define", ErrCorrupt, sv.Name)
			}
		}
		st.Version = 3
	}
	if st.Version == 3 {
		if st.Settings.Endpoint != "" || st.Settings.ClaimTTLMinutes != 0 || len(st.Claims) > 0 {
			return fmt.Errorf("%w: schema v%d file has claims, endpoint or claim_ttl_minutes, which only v4 defines", ErrCorrupt, st.Version)
		}
		st.Settings.ClaimTTLMinutes = DefaultClaimTTLMinutes
		st.Version = 4
	}
	if st.Version == 4 {
		if len(st.DeletedDevices) > 0 {
			return fmt.Errorf("%w: schema v%d file has deleted_devices, which only v5 defines", ErrCorrupt, st.Version)
		}
		st.Version = 5
	}
	if st.Version == 5 {
		if len(st.AgentTokens) > 0 {
			return fmt.Errorf("%w: schema v%d file has agent_tokens, which only v6 defines", ErrCorrupt, st.Version)
		}
		st.Version = 6
	}
	if st.Version == 6 {
		for _, t := range st.AgentTokens {
			if len(t.DeviceIDs) > 0 || len(t.ServiceIDs) > 0 {
				return fmt.Errorf("%w: schema v%d file has token allowlists, which only v7 defines", ErrCorrupt, st.Version)
			}
		}
		st.Version = 7
	}
	if st.Version == 7 {
		for _, sv := range st.Services {
			if sv.Kind != "" || sv.FolderDeviceID != "" || sv.FolderRoot != "" {
				return fmt.Errorf("%w: schema v%d file has folder app fields, which only v8 defines", ErrCorrupt, st.Version)
			}
		}
		if len(st.FolderProposals) > 0 {
			return fmt.Errorf("%w: schema v%d file has folder_proposals, which only v8 defines", ErrCorrupt, st.Version)
		}
		st.Version = 8
	}
	if st.Version == 8 {
		if st.Settings.RelayMode != "" || st.Settings.RelayListen != "" || st.Settings.RelayURL != "" || st.Settings.RelaySPKISHA256 != "" {
			return fmt.Errorf("%w: schema v%d file has relay fields, which only v9 defines", ErrCorrupt, st.Version)
		}
		st.Version = 9
	}
	if st.Version == 9 {
		// v10 changed the defaults, not the format. An upgrade must not
		// activate a listener or change the existing relay configuration.
		st.Version = 10
	}
	if st.Version == 10 {
		// v11 adds connect_path; empty stays direct.
		st.Version = 11
	}
	if st.Version == 11 {
		for _, t := range st.AgentTokens {
			if len(t.FolderIDs) != 0 || t.PermissionsRevision != "" || t.AppAccess != "" {
				return fmt.Errorf("%w: unexpected token permission fields before v12", ErrCorrupt)
			}
		}
		for i := range st.Devices {
			d := &st.Devices[i]
			if d.Purpose != "" || d.PurposeResult != "" || d.PurposeRequest != (devicecatalog.PurposeRequest{}) {
				return fmt.Errorf("%w: unexpected device purpose before v12", ErrCorrupt)
			}
			d.Purpose = devicecatalog.PurposeLegacy
		}
		st.Version = 12
	}
	return nil
}

// decodeState decodes state.json strictly; validation runs in decode,
// after migration.
func decodeState(data []byte) (State, error) {
	var probe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	switch {
	case probe.Version == 0:
		return State{}, fmt.Errorf("%w: missing schema version", ErrCorrupt)
	case probe.Version == 1:
		return State{}, fmt.Errorf("%w: schema v1 is a development-only format that kept PSKs in plaintext and is not migrated; "+
			"stop LazyWolf and delete or move away state.json and state.json.bak to start fresh", ErrSchema)
	case probe.Version > SchemaVersion:
		return State{}, fmt.Errorf("%w: schema version %d is newer than this build supports (%d)", ErrSchema, probe.Version, SchemaVersion)
	}
	var st State
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields() // e.g. a stray "psk" field must not be silently dropped
	if err := dec.Decode(&st); err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return st.clone(), nil
}

// Dir returns the data directory.
func (s *Store) Dir() string { return s.dir }

// StateUncertain reports a runtime quarantine; it is not persisted across Open.
func (s *Store) StateUncertain() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stateUncertain
}

// Warnings returns notices from Open (key generation, reconciliation) for
// the caller to log. They contain no key material.
func (s *Store) Warnings() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.warnings)
}

func (s *Store) warnf(format string, a ...any) {
	s.warnings = append(s.warnings, fmt.Sprintf(format, a...))
}

// Close wipes the in-memory key material. The Store must not be used after.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replaceAppGenerationsLocked(nil)
	for ch := range s.dashboardWatches {
		close(ch)
		delete(s.dashboardWatches, ch)
	}
	s.sec.wipe()
}

// afterStateWrite is a no-op in production. Tests use it to model an error
// reported after the state file has already been atomically replaced.
var afterStateWrite = func() error { return nil }

// saveState writes state.json atomically, keeping one state.json.bak.
func (s *Store) saveState(st State) error {
	wire, err := stagePolicies(s.dir, st, s.policyRefs)
	if err != nil {
		return fmt.Errorf("store: save agent permissions: %w", err)
	}
	data, err := json.MarshalIndent(wire, "", "  ")
	if err != nil {
		return fmt.Errorf("store: encode: %w", err)
	}
	if err := writeAtomic(s.dir, FileName, BackupName, append(data, '\n')); err != nil {
		return err
	}
	if err := afterStateWrite(); err != nil {
		return &targetReplaceUncertainError{err: err}
	}
	s.saveReboundQueue(st.shareQueue)
	s.policyRefs = policyRefs(wire)
	if len(s.policyRefs) > 0 {
		prunePolicies(s.dir, wire)
	}
	return nil
}

// afterFirstWrite runs between the two file writes of a mutation, naming
// the file just written. Tests replace it to simulate a crash there.
var afterFirstWrite = func(string) error { return nil }

// mutate applies fn to copies of the state and secrets, validates the
// result, persists it (see commit) and only then publishes it.
// If the change was published (even when a trailing secrets write then
// failed), the OnChange callbacks run after the lock is released.
func (s *Store) mutate(fn func(st *State, v *vault) error) error {
	s.mu.Lock()
	gen := s.gen
	err := s.mutateLocked(fn)
	changed := s.gen != gen
	hooks := slices.Clone(s.onChange)
	s.mu.Unlock()
	if changed {
		for _, h := range hooks {
			h()
		}
	}
	return err
}

func (s *Store) mutateLocked(fn func(st *State, v *vault) error) error {
	if s.stateUncertain {
		return ErrStateQuarantined
	}
	next, nv := s.st.clone(), s.sec.clone()
	if err := s.prepare(&next, &nv, fn); err != nil {
		nv.wipe()
		return err
	}
	return s.commit(next, nv)
}

func (s *Store) prepare(next *State, nv *vault, fn func(*State, *vault) error) error {
	if err := fn(next, nv); err != nil {
		return err
	}
	now := s.now()
	invalidatePurposeRequests(&s.st, next, now)
	next.pruneShareQueue(now)
	// Retire pending folder requests together with loss of the authority
	// that submitted them. Restoring access cannot revive a stale request.
	next.FolderProposals = slices.DeleteFunc(next.FolderProposals, func(p FolderProposal) bool {
		return next.folderProposalAllowed(p, now) != nil
	})
	if err := next.validate(); err != nil {
		return err
	}
	for _, d := range next.Devices {
		if _, ok := nv.psks[d.ID]; d.Status != StatusRevoked && !ok && !s.broken[d.ID] {
			return fmt.Errorf("store: internal error: device %q would have no PSK", d.Name)
		}
	}
	return nil
}

// CommittedError means state.json has already been written and published,
// but a later persistence step failed. It retains the original error for
// errors.Is/As; callers must not assume the state mutation was rolled back.
// Optional IDs identify the affected records without exposing key material.
type CommittedError struct {
	Err       error
	DeviceID  string
	ServiceID string
	ClaimID   string
}

func (e *CommittedError) Error() string { return e.Err.Error() }
func (e *CommittedError) Unwrap() error { return e.Err }

// SecretsWriteUncertainError means a secrets-first mutation failed before
// publishing the new state in memory, after its secrets write was attempted.
// The secrets file may already have changed; a subsequent state-file write may
// also have reached disk before reporting an error. Reopen and inspect before
// retrying. This is distinct from CommittedError and does not report success.
type SecretsWriteUncertainError struct{ Err error }

func (e *SecretsWriteUncertainError) Error() string { return e.Err.Error() }
func (e *SecretsWriteUncertainError) Unwrap() error { return e.Err }

// ErrStateQuarantined blocks further mutations after an ambiguous state replacement.
var ErrStateQuarantined = errors.New("store: state is quarantined")

// StateWriteUncertainError signals an ambiguous state replacement and quarantine.
type StateWriteUncertainError struct{ Err error }

func (e *StateWriteUncertainError) Error() string { return e.Err.Error() }
func (e *StateWriteUncertainError) Unwrap() error { return e.Err }

// markStateUncertain runs under s.mu; a generation change schedules the same
// synchronous callbacks as a normal publish after the lock is released.
func (s *Store) markStateUncertain(err error) error {
	var target *targetReplaceUncertainError
	if !errors.As(err, &target) {
		return err
	}
	if !s.stateUncertain {
		s.stateUncertain = true
		s.gen++
		s.replaceAppGenerationsLocked(nil)
		s.refreshDashboardWatchesLocked()
	}
	return &StateWriteUncertainError{Err: err}
}

func committedTargets(err error, deviceID, serviceID, claimID string) error {
	var committed *CommittedError
	if !errors.As(err, &committed) {
		return err
	}
	return &CommittedError{Err: err, DeviceID: deviceID, ServiceID: serviceID, ClaimID: claimID}
}

// commit persists next/nv. Order:
//   - secrets gained a key (device added): secrets.dpapi first, then
//     state.json. A crash in between leaves an orphan PSK.
//   - otherwise (device revoked): state.json first, then secrets.dpapi.
//     A crash in between leaves the revoked device's PSK as an orphan.
//
// state.json is the commit point: after publishing it, a later persistence
// failure is returned as CommittedError and cleanup is retried later.
// Takes ownership of nv.
func (s *Store) commit(next State, nv vault) error {
	if nv.gains(&s.sec) {
		if err := s.saveSecrets(&nv); err != nil {
			nv.wipe()
			s.secDirty = true // the rename may or may not have happened
			return &SecretsWriteUncertainError{Err: err}
		}
		// From here secrets.dpapi holds a key that memory does not: mark
		// it dirty so the next write removes it if state.json fails now.
		if err := afterFirstWrite(SecretsFile); err != nil {
			nv.wipe()
			s.secDirty = true
			return &SecretsWriteUncertainError{Err: err}
		}
		if err := s.saveState(next); err != nil {
			nv.wipe()
			s.secDirty = true
			return &SecretsWriteUncertainError{Err: s.markStateUncertain(err)}
		}
		s.publish(next, nv, false)
		return nil
	}
	if err := s.saveState(next); err != nil {
		nv.wipe()
		return s.markStateUncertain(err)
	}
	needSecrets := s.secDirty || !nv.equal(&s.sec)
	s.publish(next, nv, needSecrets)
	if !needSecrets {
		return nil
	}
	if err := afterFirstWrite(FileName); err != nil {
		return &CommittedError{Err: err}
	}
	if err := s.saveSecrets(&s.sec); err != nil {
		return &CommittedError{Err: fmt.Errorf("store: %s saved, but updating %s failed (retried on the next change; the leftover key is removed on the next start): %w", FileName, SecretsFile, err)}
	}
	s.secDirty = false
	return nil
}

func (s *Store) publish(next State, nv vault, dirty bool) {
	s.sec.wipe()
	s.st, s.sec, s.secDirty = next, nv, dirty
	s.gen++
	s.refreshDashboardWatchesLocked()
	for id := range s.broken {
		if i := s.st.deviceIndex(id); i < 0 || s.st.Devices[i].Status == StatusRevoked {
			delete(s.broken, id)
		}
	}
	for id := range s.browserLevels {
		if _, ok := s.sec.psks[id]; !ok {
			delete(s.browserLevels, id)
		}
	}
	s.refreshAppGenerationsLocked()
}

func newID(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// ---- reads ----

// Settings returns the current settings.
func (s *Store) Settings() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.Settings
}

// Devices returns a copy of all devices (including revoked ones).
func (s *Store) Devices() []Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.st.Devices)
}

// DeletedDevices returns a copy of the tombstones of deleted devices.
func (s *Store) DeletedDevices() []DeletedDevice {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.st.DeletedDevices)
}

// Services returns a copy of all services.
func (s *Store) Services() []Service {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneServices(s.st.Services)
}

// Grants returns a copy of all grants.
func (s *Store) Grants() []Grant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.st.Grants)
}

// Device returns one device by id.
func (s *Store) Device(id string) (Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if i := s.st.deviceIndex(id); i >= 0 {
		return s.st.Devices[i], nil
	}
	return Device{}, fmt.Errorf("device %q: %w", id, ErrNotFound)
}

// Service returns one service by id.
func (s *Store) Service(id string) (Service, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if i := s.st.serviceIndex(id); i >= 0 {
		return s.st.Services[i].clone(), nil
	}
	return Service{}, fmt.Errorf("service %q: %w", id, ErrNotFound)
}

// ServerPublicKey returns the server's public key (public data).
func (s *Store) ServerPublicKey() keys.PublicKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pub, _ := keys.ParsePublicKey(s.st.ServerPublicKey) // validated on load
	return pub
}

// ServerPrivateKey returns a copy of the server private key for the
// WireGuard engine. The caller must Zero it after use.
func (s *Store) ServerPrivateKey() keys.PrivateKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sec.server
}

// DevicePSK returns a copy of a non-revoked device's PSK, for building its
// config or peer entry. The caller must Zero it after use. A device whose
// PSK is missing from secrets.dpapi yields ErrInconsistent: no PSK is ever
// invented for an existing device.
func (s *Store) DevicePSK(id string) (keys.PresharedKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stateUncertain {
		return keys.PresharedKey{}, ErrStateQuarantined
	}
	i := s.st.deviceIndex(id)
	if i < 0 {
		return keys.PresharedKey{}, fmt.Errorf("device %q: %w", id, ErrNotFound)
	}
	d := s.st.Devices[i]
	if d.Status == StatusRevoked {
		return keys.PresharedKey{}, fmt.Errorf("%w: device %q is revoked", ErrInvalid, d.Name)
	}
	psk, ok := s.sec.psks[id]
	if !ok || s.broken[id] {
		return keys.PresharedKey{}, fmt.Errorf("device %q: %w (revoke it and add it again)", d.Name, ErrInconsistent)
	}
	return psk, nil
}

// Inconsistent reports whether a device was found without its PSK at start.
func (s *Store) Inconsistent(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.broken[id]
}

// Authorized is the per-device authorization check used by the engine for
// every new proxied flow: source tunnel IP → active device → service at
// (dstVirtualIP, port, proto) → grant. Anything else is denied.
func (s *Store) Authorized(srcTunnelIP, dstVirtualIP netip.Addr, port uint16, proto Proto) (deviceID string, svc Service, ok bool) {
	src, dst := srcTunnelIP.Unmap(), dstVirtualIP.Unmap()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stateUncertain {
		return "", Service{}, false
	}
	di := -1
	for i, d := range s.st.Devices {
		if d.Status == StatusActive && d.TunnelIP.Addr() == src && !s.broken[d.ID] {
			di = i
			break
		}
	}
	if di < 0 {
		return "", Service{}, false
	}
	si := -1
	for i, sv := range s.st.Services {
		// Match the forwarding engine: a window's catalog slot is never a TCP grant.
		if sv.Kind == "" && sv.VirtualIP == dst && sv.Port == port && sv.Proto == proto {
			si = i
			break
		}
	}
	if si < 0 {
		return "", Service{}, false
	}
	dev, sv := s.st.Devices[di], s.st.Services[si]
	if !s.st.hasGrant(dev.ID, sv.ID) {
		return "", Service{}, false
	}
	if provider, err := s.resolveProvider(&s.st, sv, ""); err != nil || provider.ID == dev.ID || (provider.ID != "" && s.appSessions[provider.ID] == 0) {
		return "", Service{}, false
	}
	return dev.ID, sv.clone(), true
}

// ---- writes ----

// UpdateSettings replaces the settings. Existing addresses must still fit.
func (s *Store) UpdateSettings(set Settings) error {
	return s.mutate(func(st *State, _ *vault) error {
		return st.replaceSettings(set)
	})
}

func (st *State) replaceSettings(set Settings) error {
	if st.Settings.DeviceCIDR != set.DeviceCIDR {
		// Changing the tunnel range must never turn a granted LAN target
		// into a device (or a retired device into a granted LAN address).
		for _, sv := range st.Services {
			ip := TargetIP(sv.TargetHost)
			if st.Settings.DeviceCIDR.Contains(ip) != set.DeviceCIDR.Contains(ip) {
				return fmt.Errorf("%w: device CIDR changes an existing service target", ErrInvalid)
			}
		}
	}
	st.Settings = set
	return nil
}

// SetEndpointIfEmpty writes ep when the saved endpoint is still empty.
// If an endpoint is already set, it is left unchanged and returned.
func (s *Store) SetEndpointIfEmpty(ep string) (applied string, changed bool, err error) {
	err = s.mutate(func(st *State, _ *vault) error {
		if st.Settings.Endpoint != "" {
			applied = st.Settings.Endpoint
			return nil
		}
		if err := ValidateEndpoint(ep); err != nil {
			return err
		}
		st.Settings.Endpoint = ep
		applied = ep
		changed = true
		return nil
	})
	return applied, changed, err
}

// AddDevice creates a pending device with the next free tunnel IP and a
// fresh PSK from crypto/rand (written to secrets.dpapi before state.json).
func (s *Store) AddDevice(name string) (Device, error) {
	return s.AddDeviceForPurpose(name, devicecatalog.PurposeHome)
}

func (s *Store) AddDeviceForPurpose(name, purpose string) (Device, error) {
	return s.addDeviceForPurpose(name, purpose, nil)
}

// AddDeviceForPurposeAsAgent also requires unrestricted invitation access.
func (s *Store) AddDeviceForPurposeAsAgent(name, purpose string, t AgentToken) (Device, error) {
	return s.addDeviceForPurpose(name, purpose, &t)
}

func (s *Store) addDeviceForPurpose(name, purpose string, agent *AgentToken) (Device, error) {
	var d Device
	err := s.mutateAuthorized(agent, ScopeInvite, "", "", func(st *State, v *vault) error {
		if !devicecatalog.ValidTarget(purpose) {
			return fmt.Errorf("%w: invalid device purpose", ErrInvalid)
		}
		if !st.permitsPurpose(purpose) {
			return ErrPurposeMode
		}
		ip, err := allocate(st.Settings.DeviceCIDR, st.usedDeviceIPs())
		if err != nil {
			return st.deviceRangeFull()
		}
		d = Device{
			ID:        newID("dev"),
			Purpose:   purpose,
			Name:      name,
			TunnelIP:  netip.PrefixFrom(ip, 32),
			Status:    StatusPending,
			CreatedAt: s.now().UTC().Truncate(time.Second),
		}
		psk, err := keys.NewPresharedKey()
		if err != nil {
			return err
		}
		v.psks[d.ID] = psk
		psk.Zero()
		st.Devices = append(st.Devices, d)
		return nil
	})
	if err != nil {
		return Device{}, err
	}
	return d, nil
}

// ActivateDevice records the public key of a pending device and marks it
// active. The client private key is never passed in.
func (s *Store) ActivateDevice(id, publicKey string) error {
	return s.mutate(func(st *State, _ *vault) error {
		i := st.deviceIndex(id)
		if i < 0 {
			return fmt.Errorf("device %q: %w", id, ErrNotFound)
		}
		d := &st.Devices[i]
		if !st.permitsPurpose(d.Purpose) {
			return ErrPurposeMode
		}
		if d.Status != StatusPending {
			return fmt.Errorf("%w: device %q is %s, not pending", ErrInvalid, d.Name, d.Status)
		}
		if s.broken[id] {
			return fmt.Errorf("device %q: %w (revoke it and add it again)", d.Name, ErrInconsistent)
		}
		pub, err := keys.ParsePublicKey(publicKey)
		if err != nil {
			return fmt.Errorf("%w: device %q public key: %v", ErrInvalid, d.Name, err)
		}
		if pub.IsZero() {
			return fmt.Errorf("%w: device %q public key is all zeros, which is not a usable WireGuard key", ErrInvalid, d.Name)
		}
		// Store the canonical spelling so validate's string comparisons
		// compare key bytes.
		d.PublicKey, d.Status = pub.String(), StatusActive
		return nil
	})
}

// RevokeDevice marks a device revoked, keeping its record (and grants, for
// the audit view), and deletes its PSK from secrets.dpapi (state.json is
// written first). Revoking twice is a no-op.
func (s *Store) RevokeDevice(id string) error {
	return s.mutate(func(st *State, v *vault) error {
		i := st.deviceIndex(id)
		if i < 0 {
			return fmt.Errorf("device %q: %w", id, ErrNotFound)
		}
		d := &st.Devices[i]
		if d.Status == StatusRevoked {
			return nil
		}
		t := s.now().UTC().Truncate(time.Second)
		d.Status, d.RevokedAt = StatusRevoked, &t
		v.del(id)
		st.revokeOpenClaims(id, s.now().UTC())
		return nil
	})
}

// DeleteDevice permanently removes a revoked device: its record, its
// grants and its claims (all already closed by the revoke) go, and a
// tombstone (DeletedDevice) keeps its tunnel IP and public key retired,
// so deleting never frees an address or makes a key acceptable again.
// A device that is not revoked yields ErrNotRevoked: revoke first, so
// the engine has already dropped the peer. Any PSK left behind (there
// should be none after a revoke) is removed too.
func (s *Store) DeleteDevice(id string) (DeletedDevice, error) {
	var tomb DeletedDevice
	err := s.mutate(func(st *State, v *vault) error {
		i := st.deviceIndex(id)
		if i < 0 {
			return fmt.Errorf("device %q: %w", id, ErrNotFound)
		}
		d := st.Devices[i]
		if d.Status != StatusRevoked {
			return fmt.Errorf("%w: device %q is %s; revoke it first", ErrNotRevoked, d.Name, d.Status)
		}
		tomb = DeletedDevice{ID: d.ID, Name: d.Name, TunnelIP: d.TunnelIP, PublicKey: d.PublicKey, DeletedAt: s.now().UTC().Truncate(time.Second)}
		st.Devices = slices.Delete(st.Devices, i, i+1)
		st.Grants = slices.DeleteFunc(st.Grants, func(g Grant) bool { return g.DeviceID == id })
		st.Claims = slices.DeleteFunc(st.Claims, func(c Claim) bool { return c.DeviceID == id })
		st.DeletedDevices = append(st.DeletedDevices, tomb)
		v.del(id)
		return nil
	})
	if err != nil {
		return DeletedDevice{}, committedTargets(err, id, "", "")
	}
	return tomb, nil
}

// AddService registers a service. If sv.VirtualIP is unset, the next free
// address in the service CIDR is allocated. sv.ID is assigned.
func (s *Store) AddService(sv Service) (Service, error) {
	return s.AddServiceWithGrants(sv, "", nil)
}

// SetLoginProtect sets a service's LoginProtect: true, false, or nil for
// auto (see Service.LoginProtected).
func (s *Store) SetLoginProtect(id string, v *bool) error {
	return s.mutate(func(st *State, _ *vault) error {
		i := st.serviceIndex(id)
		if i < 0 {
			return fmt.Errorf("service %q: %w", id, ErrNotFound)
		}
		st.Services[i].LoginProtect = nil
		if v != nil {
			st.Services[i].LoginProtect = Bool(*v)
		}
		return nil
	})
}

// SetServiceDescription changes a service's optional client-facing summary.
// Every service kind may carry one; the description never affects grants.
func (s *Store) SetServiceDescription(id, description string) (Service, error) {
	var updated Service
	err := s.mutate(func(st *State, _ *vault) error {
		i := st.serviceIndex(id)
		if i < 0 {
			return fmt.Errorf("service %q: %w", id, ErrNotFound)
		}
		st.Services[i].Description = description
		updated = st.Services[i]
		return nil
	})
	if err != nil {
		return Service{}, err
	}
	return updated.clone(), nil
}

// DeleteService removes a service and every grant that references it.
func (s *Store) DeleteService(id string) error {
	return s.mutate(func(st *State, _ *vault) error {
		i := st.serviceIndex(id)
		if i < 0 {
			return fmt.Errorf("service %q: %w", id, ErrNotFound)
		}
		if st.Services[i].Kind == KindDashboard {
			st.retireDashboard(id)
		}
		st.Services = slices.Delete(st.Services, i, i+1)
		st.Grants = slices.DeleteFunc(st.Grants, func(g Grant) bool { return g.ServiceID == id })
		return nil
	})
}

// AddGrant lets a device reach a service. Granting twice is a no-op;
// revoked devices cannot receive grants.
func (s *Store) AddGrant(deviceID, serviceID string) error {
	return s.addGrant(deviceID, serviceID, nil, nil)
}

// AddConsoleGrant checks the actual window target under the same lock as
// the grant. A stale console must never authorize an unseen replacement.
func (s *Store) AddConsoleGrant(deviceID, serviceID, reviewed string) error {
	return s.addGrant(deviceID, serviceID, nil, &reviewed)
}

// AddGrantAsAgent binds the change to the authenticated permission snapshot.
func (s *Store) AddGrantAsAgent(deviceID, serviceID string, t AgentToken) error {
	return s.addGrant(deviceID, serviceID, &t, nil)
}

func (s *Store) addGrant(deviceID, serviceID string, agent *AgentToken, reviewed *string) error {
	return s.mutateAuthorized(agent, ScopeControl, deviceID, serviceID, func(st *State, _ *vault) error {
		i := st.deviceIndex(deviceID)
		if i < 0 {
			return fmt.Errorf("device %q: %w", deviceID, ErrNotFound)
		}
		si := st.serviceIndex(serviceID)
		if si < 0 {
			return fmt.Errorf("service %q: %w", serviceID, ErrNotFound)
		}
		if st.Services[si].IsFolder() {
			return fmt.Errorf("%w: folder apps are not granted to family devices", ErrInvalid)
		}
		if st.Devices[i].Status == StatusRevoked {
			return fmt.Errorf("%w: device %q is revoked", ErrInvalid, st.Devices[i].Name)
		}
		if !st.hasGrant(deviceID, serviceID) {
			if err := s.checkWindowGrantLocked(deviceID, st.Services[si]); err != nil {
				return err
			}
			if reviewed != nil && st.Services[si].IsBrowser() && (*reviewed == "" || *reviewed != st.Services[si].ApprovalKey()) {
				return ErrBrowserSiteChanged
			}
			provider, err := s.resolveProvider(st, st.Services[si], "")
			if err != nil {
				return err
			}
			if provider.ID == deviceID {
				return fmt.Errorf("%w: provider cannot be a recipient", ErrInvalid)
			}
			st.Grants = append(st.Grants, Grant{DeviceID: deviceID, ServiceID: serviceID})
		}
		return nil
	})
}

// RemoveGrant withdraws a grant. Removing a missing grant is a no-op.
func (s *Store) RemoveGrant(deviceID, serviceID string) error {
	return s.removeGrant(deviceID, serviceID, nil)
}

// RemoveGrantAsAgent binds the change to the authenticated permission snapshot.
func (s *Store) RemoveGrantAsAgent(deviceID, serviceID string, t AgentToken) error {
	return s.removeGrant(deviceID, serviceID, &t)
}

func (s *Store) removeGrant(deviceID, serviceID string, agent *AgentToken) error {
	return s.mutateAuthorized(agent, ScopeControl, deviceID, serviceID, func(st *State, _ *vault) error {
		st.Grants = slices.DeleteFunc(st.Grants, func(g Grant) bool {
			return g.DeviceID == deviceID && g.ServiceID == serviceID
		})
		return nil
	})
}

// RenameDevice changes a device's display name (any status).
func (s *Store) RenameDevice(id, name string) error {
	return s.mutate(func(st *State, _ *vault) error {
		i := st.deviceIndex(id)
		if i < 0 {
			return fmt.Errorf("device %q: %w", id, ErrNotFound)
		}
		st.Devices[i].Name = name
		return nil
	})
}

// UpdateService replaces the service with ID sv.ID, including its
// LoginProtect. An unset sv.VirtualIP keeps the current address. Grants
// are kept; the engine closes live flows the new definition no longer
// matches (address, port, protocol or target).
func (s *Store) UpdateService(sv Service) (Service, error) {
	err := s.mutate(func(st *State, _ *vault) error {
		i := st.serviceIndex(sv.ID)
		if i < 0 {
			return fmt.Errorf("service %q: %w", sv.ID, ErrNotFound)
		}
		if st.Services[i].IsBrowser() || sv.IsBrowser() {
			return fmt.Errorf("%w: use the dedicated browser site editor", ErrInvalid)
		}
		if st.Services[i].IsFolder() || sv.IsFolder() {
			return fmt.Errorf("%w: folder apps cannot be updated as mesh services", ErrInvalid)
		}
		// Preserve legacy shares when editing display or protection settings,
		// but never allow a target change to bypass device publication rules.
		old := st.Services[i]
		if old.TargetHost != sv.TargetHost || old.TargetPort != sv.TargetPort || old.Proto != sv.Proto {
			provider, err := s.bindProvider(st, &sv, "")
			if err != nil {
				return err
			}
			if provider != "" && st.hasGrant(provider, sv.ID) {
				return fmt.Errorf("%w: provider cannot be a recipient", ErrInvalid)
			}
		}
		if !sv.VirtualIP.IsValid() {
			sv.VirtualIP = st.Services[i].VirtualIP
		}
		sv = sv.clone()
		st.Services[i] = sv
		return nil
	})
	if err != nil {
		return Service{}, err
	}
	return sv.clone(), nil
}

// ---- helpers on State ----

func (st *State) deviceIndex(id string) int {
	return slices.IndexFunc(st.Devices, func(d Device) bool { return d.ID == id })
}

func (st *State) serviceIndex(id string) int {
	return slices.IndexFunc(st.Services, func(sv Service) bool { return sv.ID == id })
}

func (st *State) hasGrant(deviceID, serviceID string) bool {
	return slices.ContainsFunc(st.Grants, func(g Grant) bool {
		return g.DeviceID == deviceID && g.ServiceID == serviceID
	})
}

// Revoked devices keep their address: it is never handed to a new device.
// deviceRangeFull explains a failed device address allocation: who holds
// the addresses (tombstones keep theirs for good) and what to change.
func (st *State) deviceRangeFull() error {
	p := st.Settings.DeviceCIDR.Masked()
	tombs := 0
	for _, t := range st.DeletedDevices {
		if p.Contains(t.TunnelIP.Addr()) {
			tombs++
		}
	}
	return fmt.Errorf("%w: no free tunnel address left in %s: the remaining addresses are taken by %d existing device(s) (revoked ones included) and %d deleted-device tombstone(s), whose addresses are never reused; widen settings.device_cidr to a larger range that still contains the existing devices' addresses (e.g. a /23 around a full /24)",
		ErrInvalid, p, len(st.Devices), tombs)
}

func (st *State) usedDeviceIPs() map[netip.Addr]bool {
	m := make(map[netip.Addr]bool, len(st.Devices)+len(st.DeletedDevices))
	for _, d := range st.Devices {
		m[d.TunnelIP.Addr()] = true
	}
	for _, d := range st.DeletedDevices {
		m[d.TunnelIP.Addr()] = true // retired for good (see DeletedDevice)
	}
	return m
}

func (st *State) usedServiceIPs() map[netip.Addr]bool {
	m := make(map[netip.Addr]bool, len(st.Services))
	for _, sv := range st.Services {
		m[sv.VirtualIP] = true
	}
	return m
}

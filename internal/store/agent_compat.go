package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// A v12 reader rejects unknown fields, and an empty service allowlist means
// unrestricted access. Never drop just app_access. Instead, a new-format
// credential has an immutable policy and a v12-compatible, non-authenticating
// reference in state.json. Only state.json commits the change. Old binaries
// can still revoke the credential and modify other records. Legacy credentials
// have no extra files or conversion.
const agentPolicyDir = "agent-policies"

// A dot cannot occur in a real token's base64url display prefix.
const policyPrefix = AgentTokenPrefix + "v2."

func (st *State) suspendedAgentCount(now time.Time) int {
	n := 0
	for _, t := range st.AgentTokens {
		if t.Status(now) == AgentTokenSuspended {
			n++
		}
	}
	return n
}

func policyRef(server string, data []byte) string {
	h := sha256.New()
	h.Write([]byte("lazywolf/agent-policy/v1\x00" + server + "\x00"))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func policyName(ref string) string {
	// Keep hashes out of paths and filesystem errors.
	key := sha256.Sum256([]byte("lazywolf/agent-policy/file\x00" + ref))
	return hex.EncodeToString(key[:]) + ".json"
}

func policyView(t AgentToken, ref string) AgentToken {
	t.TokenHash, t.AppAccess, t.Prefix = ref, "", policyPrefix
	// Older readers reject both the field and scope. A dashboard-only
	// reference needs a valid legacy scope, but can never authenticate.
	if t.HasScope(ScopeDashboardSnapshot) {
		t.DashboardChecks = nil
		t.Scopes = slices.DeleteFunc(slices.Clone(t.Scopes), func(scope string) bool {
			return scope == ScopeDashboardSnapshot
		})
		if len(t.Scopes) == 0 {
			t.Scopes = []string{ScopeRead}
		}
	}
	name := []rune("【需新版，已暂停】" + t.Name)
	t.Name = strings.TrimSpace(string(name[:min(len(name), maxNameLen)]))
	// Preserve all fields that old administrative actions use, including
	// revocation. A restricted v12 list must contain every explicit folder.
	if len(t.ServiceIDs) != 0 {
		t.ServiceIDs = append(slices.Clone(t.ServiceIDs), t.FolderIDs...)
	}
	return t
}

func policyRefs(wire State) map[string]bool {
	refs := make(map[string]bool)
	for _, t := range wire.AgentTokens {
		if t.Prefix == policyPrefix {
			refs[t.TokenHash] = true
		}
	}
	return refs
}

func stagePolicies(dir string, st State, committed map[string]bool) (State, error) {
	st.AgentTokens = slices.Clone(st.AgentTokens)
	for i, t := range st.AgentTokens {
		if t.AppAccess == "" {
			continue
		}
		// Revocation belongs exclusively to the authoritative state. It
		// must survive both a downgrade and an unrelated legacy edit.
		policy := t
		policy.RevokedAt = nil
		data, err := json.Marshal(policy)
		if err != nil {
			return State{}, err
		}
		ref := policyRef(st.ServerPublicKey, data)
		st.AgentTokens[i] = policyView(t, ref)
		// Revoking a token must still work when an already committed
		// companion becomes unreadable. The tombstone lives in state.json.
		if committed[ref] {
			continue
		}
		folder := filepath.Join(dir, agentPolicyDir)
		if err := os.MkdirAll(folder, 0700); err != nil {
			return State{}, err
		}
		if !policyDirectory(folder) {
			return State{}, errors.New("unsafe agent policy directory")
		}
		name := policyName(ref)
		existing, err := os.ReadFile(filepath.Join(folder, name))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := WriteFileAtomic(folder, name, data); err != nil {
				return State{}, err
			}
			syncDir(dir)
		case err != nil:
			return State{}, err
		case !bytes.Equal(existing, data):
			return State{}, fmt.Errorf("%w: agent policy mismatch", ErrCorrupt)
		}
	}
	return st, nil
}

// The reference is not a usable token hash. A missing policy (including
// a backup restored without its companion directory) must never grant access.
// A legacy edit invalidates the binding. Never overwrite that administrator's
// decision with an earlier permission snapshot. Report whether an older
// server changed a dashboard while its policy was suspended.
func restorePolicies(dir string, st *State) (bool, error) {
	folder := filepath.Join(dir, agentPolicyDir)
	retired := false
	for i, wire := range st.AgentTokens {
		if wire.Prefix != policyPrefix || wire.AppAccess != "" {
			continue
		}
		if !policyDirectory(folder) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(folder, policyName(wire.TokenHash)))
		if err != nil {
			continue
		}
		var t AgentToken
		if policyRef(st.ServerPublicKey, data) != wire.TokenHash || json.Unmarshal(data, &t) != nil ||
			t.AppAccess == "" || t.ID != wire.ID || t.RevokedAt != nil || t.Prefix == policyPrefix {
			continue
		}
		t.RevokedAt = wire.RevokedAt
		projected := policyView(t, wire.TokenHash)
		if projected.PermissionVersion() != wire.PermissionVersion() ||
			projected.Name != wire.Name ||
			!t.CreatedAt.Equal(wire.CreatedAt) || !t.ExpiresAt.Equal(wire.ExpiresAt) {
			// This credential remained unusable in the old server. Leave the
			// reference inactive if the old editor changed its permissions.
			continue
		}
		// A server that understands dashboards but not snapshot grants
		// can still change or remove a site during a rollback. Retire only
		// the affected approvals, never replace them with today's keys.
		for j, pair := range t.DashboardChecks {
			id, key, ok := parseDashboardCheck(pair)
			if !ok || key == retiredDashboardKey {
				continue
			}
			k := st.serviceIndex(id)
			if k < 0 || st.Services[k].ApprovalKey() != key {
				t.DashboardChecks[j] = id + "/" + retiredDashboardKey
				t.PermissionsRevision = newID("prm")
				retired = true
			}
		}
		st.AgentTokens[i] = t
	}
	return retired, st.validateAgentTokens()
}

func policyDirectory(folder string) bool {
	info, err := os.Lstat(folder)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// Retain everything referenced by the committed state or the one recovery
// generation. A cleanup problem must never turn a successful commit into a
// reported failure or remove an unknown file.
func prunePolicies(dir string, wire State) {
	folder := filepath.Join(dir, agentPolicyDir)
	if !policyDirectory(folder) {
		return
	}
	entries, err := os.ReadDir(folder)
	if err != nil || len(entries) == 0 {
		return
	}
	keep := make(map[string]bool)
	for _, t := range wire.AgentTokens {
		keep[policyName(t.TokenHash)] = true
	}
	prev, err := os.ReadFile(filepath.Join(dir, BackupName))
	if err != nil {
		return
	}
	backup, err := decodeState(prev)
	if err != nil {
		return
	}
	for _, t := range backup.AgentTokens {
		keep[policyName(t.TokenHash)] = true
	}
	for _, entry := range entries {
		name := entry.Name()
		stem, ok := strings.CutSuffix(name, ".json")
		if !ok || len(stem) != 64 || !isHex(stem) || !entry.Type().IsRegular() || keep[name] {
			continue
		}
		path := filepath.Join(folder, name)
		data, err := os.ReadFile(path)
		if err == nil && policyName(policyRef(wire.ServerPublicKey, data)) == name {
			_ = os.Remove(path)
		}
	}
}

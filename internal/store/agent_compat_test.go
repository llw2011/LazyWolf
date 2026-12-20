package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgentPolicyStagingAndRecovery(t *testing.T) {
	s, dir := open(t)
	pc := mustDevice(t, s, "书房", true)
	a := mustService(t, s, "相册", 80)
	f, err := s.AddFolderApp("资料", pc.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, FileName)
	read := func(name string) []byte {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	scopes := []string{ScopeRead, ScopeFilesRead, ScopeAudit}
	tok, plain, err := s.CreateAgentTokenWithAppAccess(strings.Repeat("书", maxNameLen), scopes, time.Time{}, []string{pc.ID}, []string{a.ID}, []string{f.ID}, AppAccessSelected)
	if err != nil {
		t.Fatal(err)
	}
	first := read(target)
	wire, _, err := decode(first)
	if err != nil || bytes.Contains(first, []byte(`"app_access"`)) || bytes.Contains(first, []byte(plain)) {
		t.Fatal("invalid v12 document")
	}
	ref := wire.AgentTokens[0]
	if ref.Prefix != policyPrefix || ref.TokenHash == HashAgentToken(plain) || !ref.AllowsService(f.ID) {
		t.Fatal("unexpected projected token")
	}
	file := filepath.Join(dir, agentPolicyDir, policyName(ref.TokenHash))
	original := read(file)
	if bytes.Contains(original, []byte(plain)) {
		t.Fatal("policy contains credential")
	}
	// A failed policy write must not publish a different state in memory or on disk.
	held := filepath.Join(dir, "held")
	if err = os.Rename(filepath.Join(dir, agentPolicyDir), held); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, agentPolicyDir), nil, 0600); err != nil {
		t.Fatal(err)
	}
	update := func() (AgentToken, error) {
		return s.UpdateAgentTokenWithAppAccess(tok.ID, tok.PermissionVersion(), scopes, []string{pc.ID}, nil, nil, AppAccessNone)
	}
	if _, err = update(); err == nil || !bytes.Equal(first, read(target)) || s.AgentTokens()[0].AppAccess != AppAccessSelected {
		t.Fatal("failed policy write committed")
	}
	if err = os.Remove(filepath.Join(dir, agentPolicyDir)); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(held, filepath.Join(dir, agentPolicyDir)); err != nil {
		t.Fatal(err)
	}
	next, err := update()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, read(file)) || !bytes.Equal(first, read(filepath.Join(dir, BackupName))) {
		t.Fatal("backup lost its policy")
	}
	snap, _, err := decode(first)
	if err != nil {
		t.Fatal(err)
	}
	if retired, err := restorePolicies(dir, &snap); retired || err != nil || snap.AgentTokens[0].PermissionVersion() != tok.PermissionVersion() {
		t.Fatal("recovery generation failed")
	}
	s.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.LookupAgentToken(plain)
	if err != nil || got.PermissionVersion() != next.PermissionVersion() || got.AllowsService(a.ID) || !got.AllowsFolder(f, false) {
		t.Fatal("new generation not restored")
	}
	if _, err = s.RevokeAgentToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("obsolete sidecar survived backup rotation")
	}
}

func TestAgentPolicyIncompatibleReferenceIsSuspended(t *testing.T) {
	s, dir := open(t)
	defer s.Close()
	tok, plain, err := s.CreateAgentTokenWithAppAccess("助手", []string{ScopeRead}, time.Time{}, nil, nil, nil, AppAccessNone)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := stagePolicies(dir, s.st, nil)
	if err != nil {
		t.Fatal(err)
	}
	ref := projected.AgentTokens[0]
	check := func(st State) {
		t.Helper()
		if _, err := restorePolicies(dir, &st); err != nil {
			t.Fatal(err)
		}
		if st.AgentTokens[0].Status(s.now()) != AgentTokenSuspended {
			t.Fatal("invalid reference became active")
		}
		if _, err := st.activeAgentToken(tok.ID, s.now()); !errors.Is(err, ErrTokenPermissionsChanged) {
			t.Fatal("suspended permission was editable")
		}
	}
	changed := projected.clone()
	changed.AgentTokens[0].PermissionsRevision = newID("prm")
	check(changed)
	foreign := projected.clone()
	foreign.ServerPublicKey = "other"
	check(foreign)
	file := filepath.Join(dir, agentPolicyDir, policyName(ref.TokenHash))
	original, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	check(projected.clone())
	if r := Inspect(dir); r.StateErr != nil || r.SuspendedAgents != 1 {
		t.Fatal("missing doctor warning")
	}
	if _, err = s.RevokeAgentToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.LookupAgentToken(plain); !errors.Is(err, ErrTokenRevoked) {
		t.Fatal("revocation blocked by corrupt companion")
	}
	if err = os.Remove(file); err != nil {
		t.Fatal(err)
	}
	check(projected.clone())
	s.Close()
	if err = os.WriteFile(file, original, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = reopened.LookupAgentToken(plain); !errors.Is(err, ErrTokenRevoked) {
		t.Fatal("restoring policy undid revocation")
	}
}

func TestAgentInlineRecoveryAndSuspensionLimit(t *testing.T) {
	s, dir := open(t)
	create := func(s *Store) (AgentToken, string, error) {
		return s.CreateAgentTokenWithAppAccess("助手", []string{ScopeRead}, time.Time{}, nil, nil, nil, AppAccessNone)
	}
	tok, plain, err := create(s)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := json.Marshal(s.st)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err = WriteFileAtomic(dir, FileName, dev); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.LookupAgentToken(plain); err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil || bytes.Contains(current, []byte(`"app_access"`)) {
		t.Fatal("inline permissions left on disk")
	}
	backup, err := os.ReadFile(filepath.Join(dir, BackupName))
	if err != nil || !bytes.Equal(backup, dev) {
		t.Fatal("inline backup missing")
	}
	for i := 1; i < maxAgentTokens; i++ {
		if _, _, err = create(s); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	if err = os.Rename(filepath.Join(dir, agentPolicyDir), filepath.Join(dir, "held")); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if len(s.Warnings()) == 0 || Inspect(dir).SuspendedAgents != maxAgentTokens {
		t.Fatal("missing warning")
	}
	if _, _, err = create(s); !errors.Is(err, ErrInvalid) {
		t.Fatal("suspension bypassed issuance limit")
	}
	if _, err = s.RevokeAgentToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = create(s); err != nil {
		t.Fatal(err)
	}
}

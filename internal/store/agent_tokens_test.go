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

func TestCreateAgentTokenHashOnlyPersistence(t *testing.T) {
	s, dir := open(t)
	tok, plain, err := s.CreateAgentToken("家庭助手", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !ValidAgentTokenFormat(plain) || !strings.HasPrefix(plain, AgentTokenPrefix) {
		t.Fatalf("issued token format: %q", prefixOf(plain))
	}
	if tok.TokenHash != HashAgentToken(plain) || tok.TokenHash == plain {
		t.Fatal("stored hash must be SHA-256 of the plaintext, not the secret")
	}
	if tok.Prefix == "" || tok.Prefix == plain || !strings.HasPrefix(plain, tok.Prefix) {
		t.Fatalf("prefix %q should be a short prefix of the secret", tok.Prefix)
	}
	if tok.Name != "家庭助手" || !tok.HasScope(ScopeRead) || tok.Status(s.now()) != AgentTokenActive {
		t.Fatalf("record: %+v", tok)
	}
	if tok.ExpiresAt.Sub(tok.CreatedAt) != DefaultAgentTokenTTL {
		t.Fatalf("default TTL: created=%s expires=%s", tok.CreatedAt, tok.ExpiresAt)
	}

	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(plain)) {
		t.Fatal("plaintext token written to state.json")
	}
	if !bytes.Contains(data, []byte(tok.TokenHash)) {
		t.Fatal("token hash missing from state.json")
	}
	if !bytes.Contains(data, []byte(`"version": 12`)) {
		t.Fatal("new tokens require schema v12")
	}

	list := s.AgentTokens()
	if len(list) != 1 || list[0].TokenHash != tok.TokenHash || list[0].ID != tok.ID {
		t.Fatalf("list: %+v", list)
	}
	if got, err := s.LookupAgentToken(plain); err != nil || got.ID != tok.ID || got.TokenHash != tok.TokenHash {
		t.Fatalf("lookup: %+v, %v", got, err)
	}
}

func TestAgentTokenRevokeAndExpiry(t *testing.T) {
	s, _ := open(t)
	clk := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return clk })

	tok, plain, err := s.CreateAgentToken("助手", []string{ScopeRead}, clk.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAgentToken(plain); err != nil {
		t.Fatalf("active: %v", err)
	}
	got, err := s.RevokeAgentToken(tok.ID)
	if err != nil || got.RevokedAt == nil || got.Status(clk) != AgentTokenRevoked {
		t.Fatalf("revoke: %+v, %v", got, err)
	}
	if _, err := s.LookupAgentToken(plain); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("revoked lookup: %v", err)
	}

	_, plain2, err := s.CreateAgentToken("短期", nil, clk.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	clk = clk.Add(3 * time.Hour)
	if _, err := s.LookupAgentToken(plain2); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired lookup: %v", err)
	}
}

func TestAgentTokenUnknownAndInviteScopeRejected(t *testing.T) {
	s, _ := open(t)
	if _, err := s.LookupAgentToken("lw_not-a-canonical-token"); !errors.Is(err, ErrTokenUnknown) {
		t.Fatalf("bad format: %v", err)
	}
	tok, _, err := s.CreateAgentToken("x", []string{ScopeInvite}, time.Time{})
	if err != nil || !tok.HasScope(ScopeInvite) || tok.HasScope(ScopeRead) {
		t.Fatalf("invite scope: %+v, %v", tok, err)
	}
	both, _, err := s.CreateAgentToken("y", []string{ScopeInvite, ScopeRead, ScopeRead}, time.Time{})
	if err != nil || !both.HasScope(ScopeInvite) || !both.HasScope(ScopeRead) || len(both.Scopes) != 2 {
		t.Fatalf("both scopes: %+v, %v", both, err)
	}
	if _, _, err := s.CreateAgentToken("x", []string{"admin"}, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown scope: %v", err)
	}
	if _, err := s.RevokeAgentToken("atk_0123456789abcdef"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing revoke: %v", err)
	}
}

func TestAgentTokenDefaultTTLByScope(t *testing.T) {
	s, _ := open(t)
	clk := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return clk })
	read, _, err := s.CreateAgentToken("只读", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if read.ExpiresAt.Sub(read.CreatedAt) != DefaultAgentTokenTTL {
		t.Fatalf("read default TTL: %s", read.ExpiresAt.Sub(read.CreatedAt))
	}
	inv, _, err := s.CreateAgentToken("邀请", []string{ScopeInvite}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if inv.ExpiresAt.Sub(inv.CreatedAt) != DefaultInviteAgentTokenTTL {
		t.Fatalf("invite default TTL: %s", inv.ExpiresAt.Sub(inv.CreatedAt))
	}
	both, _, err := s.CreateAgentToken("两者", []string{ScopeRead, ScopeInvite}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if both.ExpiresAt.Sub(both.CreatedAt) != DefaultInviteAgentTokenTTL {
		t.Fatalf("read+invite default TTL: %s", both.ExpiresAt.Sub(both.CreatedAt))
	}
	explicit := clk.Add(90 * 24 * time.Hour)
	long, _, err := s.CreateAgentToken("长期邀请", []string{ScopeInvite}, explicit)
	if err != nil {
		t.Fatal(err)
	}
	if !long.ExpiresAt.Equal(explicit) || long.ExpiresAt.Sub(long.CreatedAt) != DefaultAgentTokenTTL {
		t.Fatalf("explicit invite TTL: created=%s expires=%s", long.CreatedAt, long.ExpiresAt)
	}
}

func TestIssuedAgentTokensCanonical(t *testing.T) {
	s, _ := open(t)
	for range 32 {
		_, plain, err := s.CreateAgentToken("t", nil, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if !ValidAgentTokenFormat(plain) {
			t.Fatalf("refused issued token")
		}
		raw := plain[len(AgentTokenPrefix):]
		// A non-canonical last character must be rejected.
		abc := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		i := strings.IndexByte(abc, raw[len(raw)-1])
		if i < 0 || i&3 != 0 {
			t.Fatalf("issued token is not canonical base64url")
		}
		alt := AgentTokenPrefix + raw[:len(raw)-1] + string(abc[i|1])
		if ValidAgentTokenFormat(alt) {
			t.Fatal("lenient spelling accepted")
		}
		if _, err := s.LookupAgentToken(alt); !errors.Is(err, ErrTokenUnknown) {
			t.Fatalf("non-canonical lookup: %v", err)
		}
	}
}

func TestMigrateV5AddsAgentTokens(t *testing.T) {
	s, dir := open(t)
	mustDevice(t, s, "pc", true)
	path := filepath.Join(dir, FileName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cur := []byte(`"version": 12,`)
	block := []byte(",\n  \"agent_tokens\": []")
	if !bytes.Contains(data, cur) || !bytes.Contains(data, block) {
		t.Fatalf("unexpected state.json layout: %s", data)
	}
	v5 := withoutRelaySettings(bytes.Replace(bytes.Replace(data, block, nil, 1), cur, []byte(`"version": 5,`), 1))
	if err := os.WriteFile(path, v5, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Close)
	w := strings.Join(s2.Warnings(), "\n")
	if !strings.Contains(w, "v5 to v12") || !strings.Contains(w, "agent access tokens") {
		t.Fatalf("no v5 migration warning: %q", w)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Contains(got, cur) || !bytes.Contains(got, block) {
		t.Fatal("state.json not rewritten as v12")
	}
	if len(s2.AgentTokens()) != 0 || len(s2.Devices()) != 1 {
		t.Fatalf("tokens=%d devices=%d", len(s2.AgentTokens()), len(s2.Devices()))
	}

	// A v5 file that already carries agent_tokens is refused.
	s3dir := t.TempDir()
	s3, err := Open(s3dir)
	if err != nil {
		t.Fatal(err)
	}
	mustDevice(t, s3, "pc", true)
	_, _, err = s3.CreateAgentToken("助手", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	live, _ := os.ReadFile(filepath.Join(s3dir, FileName))
	s3.Close()
	v5with := withoutRelaySettings(bytes.Replace(live, []byte(`"version": 12,`), []byte(`"version": 5,`), 1))
	if err := os.WriteFile(filepath.Join(s3dir, FileName), v5with, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(s3dir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("v5 with agent_tokens: %v", err)
	}
}

func prefixOf(s string) string {
	if len(s) > 8 {
		return s[:8] + "…"
	}
	return s
}

func TestAgentTokenJSONOmitsNothingRequired(t *testing.T) {
	s, dir := open(t)
	tok, _, err := s.CreateAgentToken("助手", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, FileName))
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.AgentTokens) != 1 || st.AgentTokens[0].TokenHash != tok.TokenHash {
		t.Fatalf("decoded: %+v", st.AgentTokens)
	}
}

func TestAgentTokenControlScopeAndTTL(t *testing.T) {
	s, _ := open(t)
	clk := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return clk })
	ctl, _, err := s.CreateAgentToken("控制", []string{ScopeControl}, time.Time{})
	if err != nil || !ctl.HasScope(ScopeControl) || ctl.HasScope(ScopeRead) {
		t.Fatalf("control scope: %+v, %v", ctl, err)
	}
	if ctl.ExpiresAt.Sub(ctl.CreatedAt) != DefaultInviteAgentTokenTTL {
		t.Fatalf("control default TTL: %s", ctl.ExpiresAt.Sub(ctl.CreatedAt))
	}
	both, _, err := s.CreateAgentToken("读控", []string{ScopeRead, ScopeControl}, time.Time{})
	if err != nil || !both.HasScope(ScopeControl) || !both.HasScope(ScopeRead) || both.ExpiresAt.Sub(both.CreatedAt) != DefaultInviteAgentTokenTTL {
		t.Fatalf("read+control: %+v, %v", both, err)
	}
	explicit := clk.Add(90 * 24 * time.Hour)
	long, _, err := s.CreateAgentToken("长期控制", []string{ScopeControl}, explicit)
	if err != nil || !long.ExpiresAt.Equal(explicit) {
		t.Fatalf("explicit control TTL: %+v, %v", long, err)
	}
}

func TestSetAgentTokenControlKeepsSecretAndOtherScopes(t *testing.T) {
	s, _ := open(t)
	tok, secret, err := s.CreateAgentToken("助手", []string{ScopeRead, ScopeInvite}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.SetAgentTokenControl(tok.ID, true)
	if err != nil || !got.HasScope(ScopeControl) || !got.HasScope(ScopeRead) || !got.HasScope(ScopeInvite) {
		t.Fatalf("enable: %+v, %v", got, err)
	}
	if got.TokenHash != tok.TokenHash || got.Prefix != tok.Prefix || !got.ExpiresAt.Equal(tok.ExpiresAt) {
		t.Fatalf("secret or expiry changed: before=%+v after=%+v", tok, got)
	}
	looked, err := s.LookupAgentToken(secret)
	if err != nil || !looked.HasScope(ScopeControl) || looked.ID != tok.ID {
		t.Fatalf("lookup after enable: %+v, %v", looked, err)
	}
	got, err = s.SetAgentTokenControl(tok.ID, false)
	if err != nil || got.HasScope(ScopeControl) || !got.HasScope(ScopeRead) || !got.HasScope(ScopeInvite) {
		t.Fatalf("cancel: %+v, %v", got, err)
	}
	only, _, err := s.CreateAgentToken("仅控制", []string{ScopeControl}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetAgentTokenControl(only.ID, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cancel last scope: %v", err)
	}
	if _, err := s.RevokeAgentToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetAgentTokenControl(tok.ID, true); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := s.SetAgentTokenControl("atk_0123456789abcdef", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}


func TestAgentTokenAllowlists(t *testing.T) {
	s, dir := open(t)
	dev := mustDevice(t, s, "书房", true)
	other := mustDevice(t, s, "手机", false)
	sv := mustService(t, s, "ssh", 22)

	for _, scope := range []string{ScopeRead, ScopeAudit, ScopeFilesRead, ScopeFilesWrite} {
		limited, _, err := s.CreateAgentTokenLimited(scope, []string{scope}, time.Time{}, []string{dev.ID}, []string{sv.ID})
		if err != nil || !limited.AllowsDevice(dev.ID) || limited.AllowsDevice(other.ID) || !limited.AllowsService(sv.ID) {
			t.Fatalf("scope %q allowlist: %v", scope, err)
		}
		wantTTL := DefaultAgentTokenTTL
		if scope == ScopeFilesWrite {
			wantTTL = DefaultInviteAgentTokenTTL
		}
		if limited.ExpiresAt.Sub(limited.CreatedAt) != wantTTL {
			t.Fatalf("scope %q TTL", scope)
		}
	}
	if _, _, err := s.CreateAgentTokenLimited("邀请", []string{ScopeInvite}, time.Time{}, nil, []string{sv.ID}); !errors.Is(err, ErrInvalid) {
		t.Fatal("application restriction without an applicable scope")
	}
	if _, _, err := s.CreateAgentTokenLimited("只读", nil, time.Time{}, []string{" "}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("blank device ID must not widen scope")
	}
	if _, _, err := s.CreateAgentTokenLimited("控制", []string{ScopeControl}, time.Time{}, []string{"dev_ffffffffffffffff"}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown device: %v", err)
	}

	tok, plain, err := s.CreateAgentTokenLimited("控制", []string{ScopeControl}, time.Time{}, []string{dev.ID, dev.ID}, []string{sv.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.DeviceIDs) != 1 || tok.DeviceIDs[0] != dev.ID || len(tok.ServiceIDs) != 1 || tok.ServiceIDs[0] != sv.ID {
		t.Fatalf("deduped allowlist: %+v", tok)
	}
	if !tok.AllowsDevice(dev.ID) || tok.AllowsDevice(other.ID) || !tok.AllowsService(sv.ID) {
		t.Fatalf("allows: %+v", tok)
	}

	openAll, _, err := s.CreateAgentToken("不限", []string{ScopeControl}, time.Time{})
	if err != nil || openAll.DeviceIDs != nil || openAll.ServiceIDs != nil || !openAll.AllowsDevice(other.ID) {
		t.Fatalf("unrestricted: %+v, %v", openAll, err)
	}

	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(plain)) {
		t.Fatal("plaintext token written to state.json")
	}
	if !bytes.Contains(data, []byte(`"device_ids"`)) || !bytes.Contains(data, []byte(dev.ID)) {
		t.Fatal("limited token missing device allowlist in state.json")
	}

	// Toggling control must keep the allowlist and not rewrite the secret hash.
	got, err := s.SetAgentTokenControl(tok.ID, true)
	if err != nil || got.TokenHash != tok.TokenHash || got.DeviceIDs[0] != dev.ID {
		t.Fatalf("idempotent control: %+v, %v", got, err)
	}

	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Close)
	listed := s2.AgentTokens()
	var reloaded AgentToken
	for _, tkn := range listed {
		if tkn.ID == tok.ID {
			reloaded = tkn
		}
	}
	if reloaded.ID == "" || len(reloaded.DeviceIDs) != 1 || reloaded.DeviceIDs[0] != dev.ID || len(reloaded.ServiceIDs) != 1 {
		t.Fatalf("reloaded: %+v", reloaded)
	}
}

func TestMigrateV6AddsTokenAllowlists(t *testing.T) {
	s, dir := open(t)
	dev := mustDevice(t, s, "pc", true)
	tok, _, err := s.CreateAgentToken("助手", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"device_ids"`)) || bytes.Contains(data, []byte(`"service_ids"`)) {
		t.Fatal("unrestricted token stored an allowlist")
	}
	v6 := withoutRelaySettings(bytes.Replace(data, []byte(`"version": 12,`), []byte(`"version": 6,`), 1))
	if err := os.WriteFile(path, v6, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Close)
	w := strings.Join(s2.Warnings(), "\n")
	if !strings.Contains(w, "v6 to v12") || !strings.Contains(w, "control-token device and service allowlists") {
		t.Fatalf("no v6 migration warning: %q", w)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Contains(got, []byte(`"version": 12,`)) {
		t.Fatal("state.json not rewritten as v12")
	}
	list := s2.AgentTokens()
	if len(list) != 1 || list[0].ID != tok.ID || len(list[0].DeviceIDs) != 0 {
		t.Fatalf("tokens after migrate: %+v", list)
	}

	// A v6 file that already carries allowlists is refused.
	s3dir := t.TempDir()
	s3, err := Open(s3dir)
	if err != nil {
		t.Fatal(err)
	}
	dev3 := mustDevice(t, s3, "pc", true)
	_, _, err = s3.CreateAgentTokenLimited("控制", []string{ScopeControl}, time.Time{}, []string{dev3.ID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	live, _ := os.ReadFile(filepath.Join(s3dir, FileName))
	s3.Close()
	v6with := withoutRelaySettings(bytes.Replace(live, []byte(`"version": 12,`), []byte(`"version": 6,`), 1))
	if !bytes.Contains(v6with, []byte(`"device_ids"`)) {
		t.Fatal("expected allowlist in fixture")
	}
	if err := os.WriteFile(filepath.Join(s3dir, FileName), v6with, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(s3dir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("v6 with allowlists: %v", err)
	}
	_ = dev
}

func TestAgentTokenAllowsEmptyIsUnrestricted(t *testing.T) {
	var tkn AgentToken
	if !tkn.AllowsDevice("dev_x") || !tkn.AllowsService("svc_x") {
		t.Fatal("nil allowlist should be unrestricted")
	}
	tkn.DeviceIDs = []string{"dev_aaaaaaaaaaaaaaaa"}
	if tkn.AllowsDevice("dev_bbbbbbbbbbbbbbbb") || !tkn.AllowsDevice("dev_aaaaaaaaaaaaaaaa") {
		t.Fatal("device allowlist")
	}
	tkn.ServiceIDs = []string{"svc_aaaaaaaaaaaaaaaa"}
	if tkn.AllowsService("svc_bbbbbbbbbbbbbbbb") || !tkn.AllowsService("svc_aaaaaaaaaaaaaaaa") {
		t.Fatal("service allowlist")
	}
}

// Existing read and control credentials have the same on-disk representation
// as before fine-grained scopes. Loading them must not add permissions, rotate
// credentials, or force a state rewrite.
func TestAgentTokenLegacyScopesReopen(t *testing.T) {
	s, dir := open(t)
	secrets := map[string]string{}
	for _, scope := range []string{ScopeRead, ScopeControl} {
		_, secret, err := s.CreateAgentToken(scope, []string{scope}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		secrets[scope] = secret
	}
	s.Close()
	file := filepath.Join(dir, FileName)
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for scope, secret := range secrets {
		got, err := reopened.LookupAgentToken(secret)
		if err != nil || len(got.Scopes) != 1 || got.Scopes[0] != scope {
			t.Fatalf("legacy %s credential changed: %v", scope, err)
		}
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("legacy state changed: %v", err)
	}
}

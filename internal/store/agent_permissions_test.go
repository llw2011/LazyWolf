package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
)

func TestAgentServiceChecksPersistWithoutGrantingAccessToNewDevices(t *testing.T) {
	s, dir := open(t)
	pc := mustDevice(t, s, "电脑", true)
	other := mustDevice(t, s, "其他", true)
	pairs := []string{pc.ID + "/TermService"}
	grant, secret, err := s.CreateAgentTokenWithPermissions("助手", []string{ScopeServiceStatus}, time.Time{}, nil, nil, nil, pairs...)
	if err != nil {
		t.Fatal(err)
	}
	key := grant.PermissionVersion()
	pairs[0] = other.ID + "/sshd"
	grant.ServiceChecks[0] = pairs[0]
	s.Close()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	live, err := st.LookupAgentToken(secret)
	if err != nil || live.PermissionVersion() != key || !live.AllowsCheck(pc.ID, "TermService") || live.AllowsCheck(other.ID, "sshd") || live.AllowsCheck(other.ID, "TermService") || live.AllowsCheck(pc.ID, "sshd") {
		t.Fatal("status check pairs aliased or changed on reload")
	}
	next, err := st.UpdateAgentTokenPermissions(grant.ID, key, []string{ScopeRead}, nil, nil, nil)
	if err != nil || next.PermissionVersion() == key || len(next.ServiceChecks) != 0 || next.AllowsCheck(pc.ID, "TermService") {
		t.Fatal("removing status scope did not close the grant")
	}
}

func TestEditAgentPermissionsKeepsCredentialAndSeparatesFolderAccess(t *testing.T) {
	s, dir := open(t)
	now := time.Now().UTC().Truncate(time.Second)
	s.SetClock(func() time.Time { return now })
	pc := mustDevice(t, s, "电脑", true)
	other := mustDevice(t, s, "其他", true)
	ssh := mustService(t, s, "SSH", 22)
	a, err := s.AddFolderApp("工作", pc.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.AddFolderApp("私人", pc.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tok, secret, err := s.CreateAgentTokenLimited("助手", []string{ScopeRead}, now.Add(time.Hour), []string{pc.ID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Less than the minimum lifetime for new tokens. An edit may neither
	// fail because of that minimum nor restart the lifetime.
	now = now.Add(time.Minute)
	folders := []string{a.ID, a.ID}
	read, err := s.UpdateAgentTokenPermissions(tok.ID, tok.Public().PermissionVersion(),
		[]string{ScopeFilesRead, ScopeRead, ScopeRead}, tok.DeviceIDs, nil, folders)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(read.Scopes, []string{ScopeRead, ScopeFilesRead}) || !slices.Equal(read.FolderIDs, []string{a.ID}) ||
		!read.AllowsService(ssh.ID) || len(read.ServiceIDs) != 0 || read.AllowsDevice(other.ID) ||
		!read.AllowsFolder(a, false) || read.AllowsFolder(a, true) || read.AllowsFolder(b, false) || read.AllowsFolder(ssh, false) {
		t.Fatal("file selection changed unrelated resources or read permissions")
	}
	key := read.PermissionVersion()
	if key == tok.PermissionVersion() || key != read.Public().PermissionVersion() || read.PermissionsRevision == "" {
		t.Fatal("permission key must change on edit and be independent of private fields")
	}
	// Neither the input nor output slices may let a caller change storage.
	folders[0], read.FolderIDs[0], read.DeviceIDs[0] = b.ID, b.ID, other.ID
	got, err := s.LookupAgentToken(secret)
	if err != nil || got.PermissionVersion() != key || !got.AllowsFolder(a, false) || got.AllowsFolder(b, false) {
		t.Fatal("edited permissions were not isolated from the caller")
	}
	unchanged, err := s.UpdateAgentTokenPermissions(tok.ID, key, got.Scopes, got.DeviceIDs, got.ServiceIDs, got.FolderIDs)
	if err != nil || unchanged.PermissionVersion() != key {
		t.Fatal("an unchanged selection must keep its version")
	}
	write, err := s.UpdateAgentTokenPermissions(tok.ID, key, []string{ScopeRead, ScopeFilesWrite}, got.DeviceIDs, nil, []string{b.ID})
	if err != nil || !write.AllowsFolder(b, false) || !write.AllowsFolder(b, true) ||
		write.AllowsFolder(a, false) || write.CanProposeFolder(pc.ID) || !write.AllowsService(ssh.ID) {
		t.Fatal("switching folders or granting write exceeded the selection")
	}
	s.Close()
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.SetClock(func() time.Time { return now })
	live, err := reopened.LookupAgentToken(secret)
	if err != nil || live.ID != tok.ID || live.TokenHash != tok.TokenHash || live.Prefix != tok.Prefix ||
		live.Name != tok.Name || !live.CreatedAt.Equal(tok.CreatedAt) || !live.ExpiresAt.Equal(tok.ExpiresAt) ||
		live.PermissionVersion() != write.PermissionVersion() || !live.AllowsFolder(b, true) || live.AllowsFolder(a, false) {
		t.Fatal("the original credential or permission selection changed on reload")
	}
	if err := reopened.DeleteService(b.ID); err != nil {
		t.Fatal(err)
	}
	live, err = reopened.LookupAgentToken(secret)
	if err != nil || !slices.Equal(live.FolderIDs, []string{b.ID}) || live.AllowsFolder(a, false) || live.CanProposeFolder(pc.ID) {
		t.Fatal("deleting the only selected folder must not unlock others")
	}
	if _, err := reopened.UpdateAgentTokenPermissions(tok.ID, live.PermissionVersion(), live.Scopes, live.DeviceIDs, nil, live.FolderIDs); !errors.Is(err, ErrInvalid) {
		t.Fatalf("saving a removed folder: %v", err)
	}
	now = tok.ExpiresAt
	if _, err := reopened.UpdateAgentTokenPermissions(tok.ID, live.PermissionVersion(), []string{ScopeRead}, nil, nil, nil); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("editing at expiry: %v", err)
	}
}

func TestAgentFolderRangeMustFitDeviceAndService(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	pc := mustDevice(t, s, "电脑", true)
	other := mustDevice(t, s, "其他", true)
	app := mustService(t, s, "应用", 80)
	folder, err := s.AddFolderApp("文件", pc.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := []string{ScopeFilesWrite}
	devs := []string{pc.ID}
	ids := []string{folder.ID}
	base, secret, err := s.CreateAgentTokenWithPermissions("助手", files, time.Time{}, devs, ids, ids)
	if err != nil || !base.AllowsFolder(folder, true) || base.AllowsService(app.ID) || base.CanProposeFolder(pc.ID) {
		t.Fatal("invalid initial permissions")
	}
	for _, tc := range []struct {
		name                               string
		scopes, devices, services, folders []string
	}{
		{"wrong device", files, []string{other.ID}, ids, ids},
		{"empty provider wildcard", files, []string{other.ID}, nil, nil},
		{"wrong app", files, devs, []string{app.ID}, ids},
		{"non-folder", files, devs, nil, []string{app.ID}},
		{"absent folder", files, devs, nil, []string{"svc_ffffffffffffffff"}},
		{"blank ID", files, devs, nil, []string{" "}},
		{"no file scope", []string{ScopeRead}, devs, nil, ids},
		{"invalid scope", []string{"admin"}, devs, nil, nil},
		{"unknown device", files, []string{"dev_ffffffffffffffff"}, nil, nil},
		{"unknown service", files, devs, []string{"svc_ffffffffffffffff"}, nil},
		{"invite only", []string{ScopeInvite}, devs, ids, nil},
	} {
		if _, _, err := s.CreateAgentTokenWithPermissions("非法", tc.scopes, time.Time{}, tc.devices, tc.services, tc.folders); !errors.Is(err, ErrInvalid) {
			t.Errorf("create %s: %v", tc.name, err)
		}
		if _, err := s.UpdateAgentTokenPermissions(base.ID, base.PermissionVersion(), tc.scopes, tc.devices, tc.services, tc.folders); !errors.Is(err, ErrInvalid) {
			t.Errorf("edit %s: %v", tc.name, err)
		}
	}
	if _, err := s.UpdateAgentTokenPermissions(base.ID, base.PermissionVersion(), nil, nil, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty edit must not imply read: %v", err)
	}
	got, err := s.LookupAgentToken(secret)
	if err != nil || got.PermissionVersion() != base.PermissionVersion() || len(s.AgentTokens()) != 1 {
		t.Fatal("invalid edits changed stored permissions")
	}
}

func TestAgentPermissionEditConcurrentAndReverted(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	base, secret, err := s.CreateAgentToken("助手", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateAgentTokenPermissions(base.ID, "", []string{ScopeControl}, nil, nil, nil); !errors.Is(err, ErrTokenPermissionsChanged) {
		t.Fatalf("missing version: %v", err)
	}
	key := base.PermissionVersion()
	for _, enabled := range []bool{true, false} {
		if _, err := s.SetAgentTokenControl(base.ID, enabled); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.UpdateAgentTokenPermissions(base.ID, key, []string{ScopeAudit}, nil, nil, nil); !errors.Is(err, ErrTokenPermissionsChanged) {
		t.Fatalf("stale version after legacy on/off: %v", err)
	}
	live, err := s.LookupAgentToken(secret)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	done := make(chan error, 2)
	for _, scope := range []string{ScopeAudit, ScopeControl} {
		go func() {
			<-start
			_, err := s.UpdateAgentTokenPermissions(base.ID, live.PermissionVersion(), []string{scope}, nil, nil, nil)
			done <- err
		}()
	}
	close(start)
	first, second := <-done, <-done
	if !((first == nil && errors.Is(second, ErrTokenPermissionsChanged)) || (second == nil && errors.Is(first, ErrTokenPermissionsChanged))) {
		t.Fatalf("concurrent changes: %v, %v", first, second)
	}
	if _, err := s.RevokeAgentToken(base.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateAgentTokenPermissions(base.ID, key, base.Scopes, nil, nil, nil); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("editing a revoked credential: %v", err)
	}
	if _, err := s.UpdateAgentTokenPermissions("missing", key, base.Scopes, nil, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown credential: %v", err)
	}
}

func TestFolderProposalRechecksLivePermissions(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	now := time.Now().UTC().Truncate(time.Second)
	s.SetClock(func() time.Time { return now })
	pc := mustDevice(t, s, "电脑", true)
	root := t.TempDir()
	scopes := []string{ScopeFilesWrite}
	tok, _, err := s.CreateAgentToken("助手", scopes, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	short, _, err := s.CreateAgentToken("临时", scopes, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	propose := func(name string, token AgentToken) FolderProposal {
		t.Helper()
		p, err := s.ProposeFolderAppWithVersion(name, pc.ID, root, token.ID, token.PermissionVersion())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := propose("旧授权", tok)
	expiring := propose("临时授权", short)
	reduced, err := s.UpdateAgentTokenPermissions(tok.ID, tok.PermissionVersion(), []string{ScopeFilesRead}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ProposeFolderApp("只读助手", pc.ID, root, tok.ID); !errors.Is(err, ErrTokenPermissionsChanged) {
		t.Fatalf("proposal without write scope: %v", err)
	}
	restored, err := s.UpdateAgentTokenPermissions(tok.ID, reduced.PermissionVersion(), scopes, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ProposeFolderAppWithVersion("过期请求", pc.ID, root, tok.ID, tok.PermissionVersion()); !errors.Is(err, ErrTokenPermissionsChanged) {
		t.Fatalf("proposal after permissions removed and restored: %v", err)
	}
	if _, err := s.ConfirmFolderProposal(old.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("original proposal revived: %v", err)
	}
	fresh := propose("新授权", restored)
	if _, err := s.RevokeAgentToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmFolderProposal(fresh.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("confirmed after revocation: %v", err)
	}
	if left := s.FolderProposals(); len(left) != 1 || left[0].ID != expiring.ID {
		t.Fatal("unrelated agent's proposal was lost")
	}
	now = short.ExpiresAt
	if len(s.FolderProposals()) != 0 {
		t.Fatal("expired proposal still shown")
	}
	if _, err := s.ConfirmFolderProposal(expiring.ID); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("confirmed after expiry: %v", err)
	}
	if len(s.Services()) != 0 {
		t.Fatal("unauthorized proposal created a folder")
	}
	// Expired proposals must not reserve a name indefinitely.
	if _, err := s.AddFolderApp(expiring.Name, pc.ID, root); err != nil {
		t.Fatalf("reuse of expired proposal's name: %v", err)
	}
}

func TestAgentWritesRecheckPermissionSnapshot(t *testing.T) {
	s, _, clk := claimStore(t)
	defer s.Close()
	old, _, err := s.CreateAgentToken("助手", []string{ScopeInvite, ScopeControl}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.AddDeviceForPurposeAsAgent("手机", devicecatalog.PurposeHome, old.Public())
	if err != nil {
		t.Fatal(err)
	}
	a := mustService(t, s, "已有应用", 80)
	b := mustService(t, s, "其他应用", 81)
	if err := s.AddGrantAsAgent(d.ID, a.ID, old.Public()); err != nil {
		t.Fatal(err)
	}
	link, err := s.CreateClaimAsAgent(d.ID, ClaimLink, HashClaimToken(token(t)), "", false, old.Public())
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a request authenticated before a downgrade. Regranting
	// exactly the same scopes must not authorize that in-flight request.
	reduced, err := s.UpdateAgentTokenPermissions(old.ID, old.PermissionVersion(), []string{ScopeRead}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkDenied := func(agent AgentToken, want error) {
		t.Helper()
		if _, err := s.AddDeviceForPurposeAsAgent("新设备", devicecatalog.PurposeHome, agent); !errors.Is(err, want) {
			t.Errorf("create device: %v, want %v", err, want)
		}
		if err := s.AddGrantAsAgent(d.ID, b.ID, agent); !errors.Is(err, want) {
			t.Errorf("add grant: %v, want %v", err, want)
		}
		if err := s.RemoveGrantAsAgent(d.ID, a.ID, agent); !errors.Is(err, want) {
			t.Errorf("remove grant: %v, want %v", err, want)
		}
		for _, relay := range []bool{false, true} {
			if _, err := s.CreateClaimAsAgent(d.ID, ClaimLink, HashClaimToken(token(t)), "", relay, agent); !errors.Is(err, want) {
				t.Errorf("create claim (relay=%v): %v, want %v", relay, err, want)
			}
		}
	}
	checkDenied(AgentToken{}, ErrTokenPermissionsChanged)
	checkDenied(reduced.Public(), ErrTokenPermissionsChanged)
	restored, err := s.UpdateAgentTokenPermissions(old.ID, reduced.PermissionVersion(), old.Scopes, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkDenied(old.Public(), ErrTokenPermissionsChanged)
	if _, err := s.RevokeAgentToken(old.ID); err != nil {
		t.Fatal(err)
	}
	checkDenied(restored.Public(), ErrTokenRevoked)
	claims, grants := s.Claims(), s.Grants()
	if len(s.Devices()) != 1 || len(grants) != 1 || grants[0].ServiceID != a.ID ||
		len(claims) != 1 || claims[0].ID != link.ID || claims[0].Status(clk.now()) != ClaimOpen {
		t.Fatal("denied request changed a device, grant, or pending invitation")
	}
}

func TestAgentWritesCheckCurrentAllowlistsAndExpiry(t *testing.T) {
	s, _, clk := claimStore(t)
	defer s.Close()
	d := mustDevice(t, s, "已选设备", false)
	other := mustDevice(t, s, "其他设备", false)
	a := mustService(t, s, "已有应用", 80)
	b := mustService(t, s, "其他应用", 81)
	tok, _, err := s.CreateAgentTokenLimited("助手", []string{ScopeInvite, ScopeControl},
		clk.now().Add(time.Hour), []string{d.ID}, []string{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	agent := tok.Public()
	if _, err := s.AddDeviceForPurposeAsAgent("新设备", devicecatalog.PurposeHome, agent); !errors.Is(err, ErrTokenPermissionsChanged) {
		t.Fatalf("new device with limited access: %v", err)
	}
	for _, change := range []func(string, string, AgentToken) error{s.AddGrantAsAgent, s.RemoveGrantAsAgent} {
		if err := change(d.ID, b.ID, agent); !errors.Is(err, ErrTokenPermissionsChanged) {
			t.Fatalf("outside app range: %v", err)
		}
		if err := change(other.ID, a.ID, agent); !errors.Is(err, ErrTokenPermissionsChanged) {
			t.Fatalf("outside device range: %v", err)
		}
		if err := change(d.ID, a.ID, agent); err != nil {
			t.Fatalf("in range: %v", err)
		}
	}
	if _, err := s.CreateClaimAsAgent(other.ID, ClaimLink, HashClaimToken(token(t)), "", false, agent); !errors.Is(err, ErrTokenPermissionsChanged) {
		t.Fatalf("unselected recipient: %v", err)
	}
	if _, err := s.CreateClaimAsAgent(d.ID, ClaimQR, "", "", false, agent); !errors.Is(err, ErrInvalid) {
		t.Fatalf("raw configuration QR: %v", err)
	}
	if _, err := s.CreateClaimAsAgent(d.ID, ClaimLink, HashClaimToken(token(t)), "", false, agent); err != nil {
		t.Fatalf("selected recipient: %v", err)
	}
	clk.add(time.Hour)
	if err := s.AddGrantAsAgent(d.ID, a.ID, agent); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired credential: %v", err)
	}
}

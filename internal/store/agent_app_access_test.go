package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAgentAppAndFolderSelectionsPersistIndependently(t *testing.T) {
	s, dir := open(t)
	pc := mustDevice(t, s, "电脑", true)
	other := mustDevice(t, s, "另一台电脑", true)
	app := mustService(t, s, "主页", 80)
	folder, err := s.AddFolderApp("工作", pc.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	devices := []string{pc.ID}
	apps := []string{app.ID}
	folders := []string{folder.ID}
	scopes := []string{ScopeControl, ScopeFilesWrite, ScopeServiceStatus}
	check := pc.ID + "/TermService"
	issue := func(mode string, services, folders []string) (AgentToken, string) {
		t.Helper()
		tok, secret, err := s.CreateAgentTokenWithAppAccess("助手", scopes, time.Time{}, devices, services, folders, mode, check)
		if err != nil {
			t.Fatal(err)
		}
		return tok, secret
	}
	selected, selectedSecret := issue(AppAccessSelected, apps, folders)
	wildcard, wildcardSecret := issue(AppAccessSelected, apps, nil)
	none, noneSecret := issue(AppAccessNone, nil, folders)
	all, allSecret := issue(AppAccessAll, nil, folders)
	legacy, legacySecret := issue("", []string{app.ID, folder.ID}, nil)
	legacyApps, legacyAppsSecret := issue("", apps, nil)

	// Create resources after issuance. Only wildcards may include them.
	newApp := mustService(t, s, "邮件", 81)
	newFolder, err := s.AddFolderApp("私人", pc.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := s.AddFolderApp("异地", other.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	lookup := func(before AgentToken, secret string) AgentToken {
		t.Helper()
		got, err := reopened.LookupAgentToken(secret)
		if err != nil || got.AppAccess != before.AppAccess || got.PermissionVersion() != before.Public().PermissionVersion() ||
			!got.AllowsCheck(pc.ID, "TermService") || got.AllowsFolder(foreign, false) || got.AllowsFolder(app, false) || got.CanProposeFolder(pc.ID) {
			t.Fatal("reopen changed permission selection or exposed another device")
		}
		return got
	}
	selected = lookup(selected, selectedSecret)
	wildcard = lookup(wildcard, wildcardSecret)
	none = lookup(none, noneSecret)
	all = lookup(all, allSecret)
	legacy = lookup(legacy, legacySecret)
	legacyApps = lookup(legacyApps, legacyAppsSecret)
	for _, tok := range []AgentToken{selected, wildcard, legacy, legacyApps} {
		if !tok.AllowsService(app.ID) || tok.AllowsService(newApp.ID) || tok.AllowsAllApps() {
			t.Fatal("ordinary app selection changed")
		}
	}
	if none.AllowsAllApps() || none.AllowsService(app.ID) || none.AllowsService(newApp.ID) ||
		!all.AllowsAllApps() || !all.AllowsService(app.ID) || !all.AllowsService(newApp.ID) {
		t.Fatal("empty service lists lost their explicit app mode")
	}
	for _, tok := range []AgentToken{selected, none, all, legacy} {
		if !tok.AllowsFolder(folder, true) || tok.AllowsFolder(newFolder, false) {
			t.Fatal("file selection was widened or lost")
		}
	}
	if !wildcard.AllowsFolder(folder, true) || !wildcard.AllowsFolder(newFolder, true) ||
		legacyApps.AllowsFolder(folder, false) || legacyApps.AllowsFolder(newFolder, false) {
		t.Fatal("explicit and legacy file wildcards were conflated")
	}

	for _, id := range []string{folder.ID, app.ID} {
		if err := reopened.DeleteService(id); err != nil {
			t.Fatal(err)
		}
	}
	for _, tok := range []AgentToken{lookup(selected, selectedSecret), lookup(none, noneSecret)} {
		if !slices.Equal(tok.FolderIDs, folders) || tok.AllowsFolder(newFolder, false) || tok.AllowsService(newApp.ID) {
			t.Fatal("deletion removed a restriction")
		}
	}
	if _, err := reopened.UpdateAgentTokenWithAppAccess(none.ID, none.PermissionVersion(), scopes, devices, nil, folders, AppAccessNone, check); !errors.Is(err, ErrInvalid) {
		t.Fatalf("saving a deleted folder: %v", err)
	}
}

func TestAgentAppAccessChangesInvalidateOldOperations(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	pc := mustDevice(t, s, "电脑", true)
	app := mustService(t, s, "主页", 80)
	folder, err := s.AddFolderApp("工作", pc.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{ScopeControl, ScopeFilesWrite}
	legacy, secret, err := s.CreateAgentToken("助手", scopes, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	oldKey := HashAgentToken(strings.Join([]string{legacy.ID, "", "control,files_write", "", "", ""}, "\x00"))
	if legacy.PermissionVersion() != oldKey {
		t.Fatal("legacy permission key changed")
	}
	setMode := func(before AgentToken, mode string) AgentToken {
		t.Helper()
		next, err := s.UpdateAgentTokenWithAppAccess(before.ID, before.PermissionVersion(), scopes, nil, nil, nil, mode)
		if err != nil || next.AppAccess != mode || next.TokenHash != legacy.TokenHash || next.ExpiresAt != legacy.ExpiresAt {
			t.Fatalf("updating app mode %q: %v", mode, err)
		}
		if changed := next.PermissionVersion() != before.PermissionVersion(); changed != (mode != before.AppAccess) {
			t.Fatal("permission revision did not match the mode edit")
		}
		return next
	}
	all := setMode(legacy, AppAccessAll)
	all = setMode(all, AppAccessAll)
	if _, err := s.ProposeFolderAppWithVersion("资料", pc.ID, t.TempDir(), all.ID, all.PermissionVersion()); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGrantAsAgent(pc.ID, app.ID, all); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(string, string, AgentToken) error{s.AddGrantAsAgent, s.RemoveGrantAsAgent} {
		if err := change(pc.ID, folder.ID, all); !errors.Is(err, ErrTokenPermissionsChanged) {
			t.Fatalf("folder treated as an ordinary app: %v", err)
		}
	}
	none := setMode(all, AppAccessNone)
	if none.CanProposeFolder(pc.ID) || len(s.FolderProposals()) != 0 || !none.AllowsFolder(folder, true) {
		t.Fatal("no-app mode must retain file writes and retire pending proposals")
	}
	if _, err := s.UpdateAgentTokenPermissions(none.ID, none.PermissionVersion(), scopes, nil, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("legacy editor reset the explicit mode: %v", err)
	}
	for _, tok := range []AgentToken{all, none} {
		if err := s.RemoveGrantAsAgent(pc.ID, app.ID, tok); !errors.Is(err, ErrTokenPermissionsChanged) {
			t.Fatalf("unauthorized grant change: %v", err)
		}
	}
	restored := setMode(none, AppAccessAll)
	if restored.PermissionVersion() == all.PermissionVersion() || len(s.FolderProposals()) != 0 {
		t.Fatal("restoring the mode revived stale authority")
	}
	live, err := s.LookupAgentToken(secret)
	if err != nil || live.PermissionVersion() != restored.PermissionVersion() || len(s.Grants()) != 1 {
		t.Fatal("app edits changed the credential or existing grants")
	}
}

func TestAgentAppAccessRejectsInvalidSelections(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	pc := mustDevice(t, s, "电脑", true)
	other := mustDevice(t, s, "未共享", true)
	app := mustService(t, s, "主页", 80)
	folder, err := s.AddFolderApp("工作", pc.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	read := []string{ScopeFilesRead}
	apps, folders, mismatch := []string{app.ID}, []string{folder.ID}, []string{other.ID}
	base, _, err := s.CreateAgentTokenWithAppAccess("助手", read, time.Time{}, nil, nil, nil, AppAccessNone)
	if err != nil || !base.AllowsFolder(folder, false) || base.AllowsFolder(folder, true) {
		t.Fatalf("file-only read access: %v", err)
	}
	for _, tc := range []struct {
		name, mode                     string
		scopes, devices, apps, folders []string
	}{
		{"unknown mode", "ALL", read, nil, nil, nil},
		{"missing selection", AppAccessSelected, read, nil, nil, nil},
		{"all with IDs", AppAccessAll, read, nil, apps, nil},
		{"none with IDs", AppAccessNone, read, nil, apps, nil},
		{"folder as app", AppAccessSelected, read, nil, folders, nil},
		{"app as folder", AppAccessNone, read, nil, nil, apps},
		{"no file access", AppAccessSelected, []string{ScopeRead}, nil, apps, folders},
		{"wrong device", AppAccessNone, read, mismatch, nil, folders},
		{"no eligible folders", AppAccessSelected, read, mismatch, apps, nil},
	} {
		if _, _, err := s.CreateAgentTokenWithAppAccess("助手", tc.scopes, time.Time{}, tc.devices, tc.apps, tc.folders, tc.mode); !errors.Is(err, ErrInvalid) {
			t.Errorf("create %s: %v", tc.name, err)
		}
		if _, err := s.UpdateAgentTokenWithAppAccess(base.ID, base.PermissionVersion(), tc.scopes, tc.devices, tc.apps, tc.folders, tc.mode); !errors.Is(err, ErrInvalid) {
			t.Errorf("update %s: %v", tc.name, err)
		}
	}
	if tokens := s.AgentTokens(); len(tokens) != 1 || tokens[0].PermissionVersion() != base.PermissionVersion() {
		t.Fatal("invalid edits changed stored permissions")
	}
}

func TestAgentAppAccessStateCompatibility(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	pc := mustDevice(t, s, "电脑", true)
	folder, err := s.AddFolderApp("工作", pc.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	check := pc.ID + "/sshd"
	legacy, _, err := s.CreateAgentTokenWithPermissions("助手", []string{ScopeServiceStatus}, time.Time{}, nil, nil, nil, check)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := HashAgentToken(strings.Join([]string{legacy.ID, "", "service_status", "", "", "", check}, "\x00"))
	data, err := json.Marshal(s.st)
	if err != nil || bytes.Contains(data, []byte(`"app_access"`)) || legacy.PermissionVersion() != oldKey {
		t.Fatal("legacy status-check state or permission version changed")
	}
	loaded, _, err := decode(data)
	if err != nil || len(loaded.AgentTokens) != 1 || loaded.AgentTokens[0].PermissionVersion() != oldKey {
		t.Fatal("failed to load a legacy token with omitted app access")
	}
	st := s.st.clone()
	tok := &st.AgentTokens[0]
	tok.AppAccess = AppAccessNone
	if tok.PermissionVersion() == oldKey {
		t.Fatal("permission version does not cover app access independently of the revision")
	}
	data, err = json.Marshal(st)
	if err != nil || !bytes.Contains(data, []byte(`"app_access":"none"`)) {
		t.Fatal("explicit restriction missing from state")
	}
	loaded, _, err = decode(data)
	if err != nil || len(loaded.AgentTokens) != 1 || loaded.AgentTokens[0].PermissionVersion() != tok.PermissionVersion() {
		t.Fatal("failed to load a valid explicit restriction")
	}
	for _, invalid := range []string{
		`"app_access":null`,
		`"app_access":""`,
		`"app_access":false`,
		`"app_access":"none","app_access":"all"`,
		`"app_access":"none","APP_ACCESS":"none"`,
	} {
		bad := bytes.Replace(data, []byte(`"app_access":"none"`), []byte(invalid), 1)
		if _, _, err := decode(bad); !errors.Is(err, ErrCorrupt) {
			t.Errorf("accepted malformed app access field %s", invalid)
		}
	}
	// Model a reader that does not recognize the extra field.
	unknown := bytes.Replace(data, []byte(`"app_access"`), []byte(`"future_app_access"`), 1)
	if _, err := decodeState(unknown); !errors.Is(err, ErrCorrupt) {
		t.Fatal("strict reader silently ignored an unknown app restriction")
	}
	for _, tc := range []struct {
		mode string
		ids  []string
	}{
		{"unknown", nil},
		{AppAccessSelected, nil},
		{AppAccessNone, []string{folder.ID}},
		{AppAccessSelected, []string{folder.ID}},
	} {
		tok.AppAccess, tok.ServiceIDs = tc.mode, tc.ids
		data, err = json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := decode(data); !errors.Is(err, ErrCorrupt) {
			t.Errorf("accepted inconsistent stored app mode %q: %v", tc.mode, err)
		}
	}
	st = State{Version: 11, AgentTokens: []AgentToken{{AppAccess: AppAccessNone}}}
	if err := migrate(&st); !errors.Is(err, ErrCorrupt) {
		t.Fatal("accepted app access in a pre-v12 state")
	}
}

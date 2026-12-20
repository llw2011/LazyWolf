package store

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAgentDashboardStoreJSON(t *testing.T) {
	for _, input := range []string{
		`{"dashboard_checks":null}`,
		`{"dashboard_checks":true}`,
		`{"dashboard_checks":"all"}`,
		`{"dashboard_checks":[],"dashboard_checks":[]}`,
		`{"dashboard_checks":["x"],"DASHBOARD_CHECKS":[]}`,
	} {
		if err := json.Unmarshal([]byte(input), &AgentToken{}); err == nil {
			t.Fatal("accepted ambiguous dashboard checks")
		}
	}
	for _, input := range []string{`{}`, `{"dashboard_checks":[]}`} {
		var tok AgentToken
		if err := json.Unmarshal([]byte(input), &tok); err != nil || len(tok.DashboardChecks) != 0 {
			t.Fatal("legacy or explicitly empty selection did not decode")
		}
	}
}

func agentTestBoard(t *testing.T, s *Store, name string, port uint16) Service {
	t.Helper()
	sv, err := s.AddService(Service{Kind: KindDashboard, Name: name, Port: 80, Proto: TCP,
		TargetHost: "127.0.0.1", TargetPort: port, BrowserHTTPS: true,
		BrowserCertSHA256: strings.Repeat("ab", 32), BrowserAllowExpired: true})
	if err != nil {
		t.Fatal(err)
	}
	return sv
}

func boardPair(sv Service) string { return sv.ID + "/" + sv.ApprovalKey() }

func issueBoardToken(t *testing.T, s *Store, board Service) (AgentToken, string) {
	t.Helper()
	tok, value, err := s.CreateAgentTokenWithChecks("board", []string{ScopeDashboardSnapshot}, time.Time{},
		nil, nil, nil, AppAccessNone, nil, []string{boardPair(board)})
	if err != nil {
		t.Fatal(err)
	}
	return tok.Public(), value
}

func TestAgentDashboardStoreSelection(t *testing.T) {
	s, dir := open(t)
	board := agentTestBoard(t, s, "board", 8080)
	device := mustDevice(t, s, "provider", true)
	folder, err := s.AddFolderApp("shared", device.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ordinary, _, err := s.CreateAgentTokenWithPermissions("legacy", []string{ScopeRead, ScopeControl, ScopeFilesWrite},
		time.Time{}, nil, nil, nil)
	if err != nil || !ordinary.AllowsService(board.ID) || ordinary.AllowsDashboard(board) {
		t.Fatal("legacy inventory or control implied a dashboard selection")
	}
	if _, _, err := s.OpenAgentDashboard(ordinary.Public(), board.ID); !errors.Is(err, ErrTokenPermissionsChanged) {
		t.Fatal("ordinary app access opened a dashboard")
	}
	pairs := []string{boardPair(board)}
	scopes := []string{ScopeServiceStatus, ScopeFilesRead, ScopeDashboardSnapshot}
	tok, value, err := s.CreateAgentTokenWithChecks("limited", scopes, time.Time{}, []string{device.ID}, nil,
		[]string{folder.ID}, AppAccessNone, []string{device.ID + "/sshd"}, pairs)
	if err != nil {
		t.Fatal(err)
	}
	key := tok.PermissionVersion()
	next := agentTestBoard(t, s, "new board", 8081)
	view := tok.Public()
	pairs[0], tok.DashboardChecks[0] = boardPair(next), boardPair(next)
	if key == tok.PermissionVersion() || key != view.PermissionVersion() {
		t.Fatal("dashboard selection omitted from permission version or public copy aliased")
	}
	s.AgentTokens()[1].DashboardChecks[0] = boardPair(next)
	live, err := s.LookupAgentToken(value)
	if err != nil || key != live.PermissionVersion() {
		t.Fatal("caller modified a stored selection")
	}
	wire := diskState(t, dir).AgentTokens[1]
	if wire.Prefix != policyPrefix || wire.TokenHash == tok.TokenHash || len(wire.DashboardChecks) != 0 ||
		wire.HasScope(ScopeDashboardSnapshot) || !wire.HasScope(ScopeServiceStatus) {
		t.Fatal("legacy projection exposed an active policy or lost its compatible fields")
	}
	s.Close()
	back, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	got, err := back.LookupAgentToken(value)
	if err != nil || got.PermissionVersion() != key || !got.AllowsDashboard(board) || got.AllowsDashboard(next) ||
		got.AllowsService(board.ID) || !got.AllowsFolder(folder, false) || !got.AllowsCheck(device.ID, "sshd") ||
		got.HasScope(ScopeRead) || got.HasScope(ScopeControl) || len(back.Grants()) != 0 {
		t.Fatal("snapshot approval crossed an unrelated permission boundary")
	}
	if _, _, err := back.OpenAgentDashboard(view, next.ID); !errors.Is(err, ErrTokenPermissionsChanged) {
		t.Fatal("future dashboard implicitly granted")
	}
}

func TestAgentDashboardStoreRejectsInvalidChecks(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	board := agentTestBoard(t, s, "board", 8080)
	ordinary := mustService(t, s, "ordinary", 8081)
	window, err := s.AddService(Service{Kind: KindDynamicBrowser, Name: "window", Port: 80, Proto: TCP, TargetHost: "127.0.0.1", TargetPort: 8082})
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := issueBoardToken(t, s, board)
	scopes, valid := tok.Scopes, tok.DashboardChecks
	for _, tc := range []struct {
		name, mode     string
		scopes, checks []string
	}{
		{"missing scope", AppAccessNone, []string{ScopeRead}, valid},
		{"missing mode", "", scopes, valid},
		{"empty", AppAccessAll, scopes, nil},
		{"no digest", AppAccessNone, scopes, []string{board.ID}},
		{"invalid digest", AppAccessNone, scopes, []string{board.ID + "/" + strings.Repeat("A", 64)}},
		{"stale digest", AppAccessNone, scopes, []string{board.ID + "/" + ordinary.ApprovalKey()}},
		{"unknown", AppAccessNone, scopes, []string{newID("svc") + "/" + board.ApprovalKey()}},
		{"ordinary", AppAccessNone, scopes, []string{boardPair(ordinary)}},
		{"window", AppAccessNone, scopes, []string{boardPair(window)}},
		{"duplicate", AppAccessNone, scopes, []string{valid[0], valid[0]}},
		{"retired", AppAccessNone, scopes, []string{board.ID + "/" + retiredDashboardKey}},
	} {
		if _, _, err := s.CreateAgentTokenWithChecks("invalid", tc.scopes, time.Time{}, nil, nil, nil, tc.mode, nil, tc.checks); !errors.Is(err, ErrInvalid) {
			t.Errorf("created token with %s", tc.name)
		}
		if _, err := s.UpdateAgentTokenWithChecks(tok.ID, tok.PermissionVersion(), tc.scopes, nil, nil, nil, tc.mode, nil, tc.checks); !errors.Is(err, ErrInvalid) {
			t.Errorf("updated token with %s", tc.name)
		}
		st := s.st.clone()
		bad := &st.AgentTokens[0]
		bad.AppAccess, bad.Scopes, bad.DashboardChecks = tc.mode, tc.scopes, tc.checks
		if tc.name != "retired" && !errors.Is(st.validateAgentTokens(), ErrInvalid) {
			t.Errorf("accepted stored token with %s", tc.name)
		}
	}
	if got := s.AgentTokens(); len(got) != 1 || got[0].PermissionVersion() != tok.PermissionVersion() {
		t.Fatal("invalid permission edit had side effects")
	}
}

func TestAgentDashboardStoreLease(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	board := agentTestBoard(t, s, "board", 8080)
	other := agentTestBoard(t, s, "other", 8081)
	tok, _ := issueBoardToken(t, s, board)
	grant, release, err := s.OpenAgentDashboard(tok, board.ID)
	if err != nil || grant.Revoked == nil || grant.Kind != KindDashboard || grant.Start != "https://127.0.0.1:8080/" ||
		!grant.AllowExpired || grant.CertificateSHA256 != board.BrowserCertSHA256 {
		t.Fatal("lease lost the reviewed site or certificate policy")
	}
	defer release()
	_, done, err := s.OpenAgentDashboard(tok, board.ID)
	if err != nil {
		t.Fatal(err)
	}
	done()
	done()
	if len(s.dashboardWatches) != 1 {
		t.Fatal("releasing one lease affected another or leaked a subscription")
	}
	edit := func(before AgentToken, selected Service) AgentToken {
		t.Helper()
		next, err := s.UpdateAgentTokenWithChecks(tok.ID, before.PermissionVersion(), tok.Scopes, nil, nil, nil,
			AppAccessNone, nil, []string{boardPair(selected)})
		if err != nil {
			t.Fatal(err)
		}
		return next.Public()
	}
	if edit(tok, board).PermissionVersion() != tok.PermissionVersion() {
		t.Fatal("unchanged selection retired a live credential")
	}
	select {
	case <-grant.Revoked:
		t.Fatal("unchanged selection cancelled a lease")
	default:
	}
	s.OnChange(func() { requireAppRevoked(t, grant.Revoked) })
	changed := edit(tok, other)
	restored := edit(changed, board)
	if len(s.dashboardWatches) != 0 || restored.PermissionVersion() == tok.PermissionVersion() || !changed.AllowsDashboard(other) {
		t.Fatal("selection change did not retire the old operation")
	}
	if _, _, err := s.OpenAgentDashboard(tok, board.ID); !errors.Is(err, ErrTokenPermissionsChanged) {
		t.Fatal("restoring a selection revived a stale authentication")
	}
	live, end, err := s.OpenAgentDashboard(restored, board.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	if _, err := s.RevokeAgentToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	requireAppRevoked(t, live.Revoked)
	if _, _, err := s.OpenAgentDashboard(restored, board.ID); !errors.Is(err, ErrTokenRevoked) {
		t.Fatal("revoked credential admitted")
	}
}

func TestAgentDashboardStoreSiteChanges(t *testing.T) {
	for _, change := range []string{"port", "certificate", "expiry policy", "delete"} {
		t.Run(change, func(t *testing.T) {
			s, dir := open(t)
			board := agentTestBoard(t, s, "board", 8080)
			tok, value := issueBoardToken(t, s, board)
			grant, release, err := s.OpenAgentDashboard(tok, board.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			original := BrowserSiteChange{ApprovalKey: board.ApprovalKey(), DeviceIDs: []string{},
				TargetHost: board.TargetHost, TargetPort: board.TargetPort, BrowserHTTPS: true,
				BrowserCertSHA256: board.BrowserCertSHA256, BrowserAllowExpired: true}
			if _, err := s.UpdateBrowserSite(board.ID, original); err != nil || s.AgentTokens()[0].PermissionVersion() != tok.PermissionVersion() {
				t.Fatal("no-op site edit retired approval")
			}
			edited := original
			switch change {
			case "port":
				edited.TargetPort++
			case "certificate":
				edited.BrowserCertSHA256 = strings.Repeat("cd", 32)
			case "expiry policy":
				edited.BrowserAllowExpired = false
			}
			if change == "delete" {
				if err := s.DeleteService(board.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				updated, err := s.UpdateBrowserSite(board.ID, edited)
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := s.CreateAgentTokenWithChecks("stale", tok.Scopes, time.Time{}, nil, nil, nil, AppAccessNone, nil, tok.DashboardChecks); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "dashboard selection changed") {
					t.Fatal("stale approval accepted or wrong diagnostic")
				}
				original.ApprovalKey = updated.ApprovalKey()
				if _, err := s.UpdateBrowserSite(board.ID, original); err != nil {
					t.Fatal(err)
				}
			}
			requireAppRevoked(t, grant.Revoked)
			s.Close()
			back, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer back.Close()
			got, err := back.LookupAgentToken(value)
			if err != nil || got.PermissionsRevision == tok.PermissionsRevision || got.AllowsDashboard(board) ||
				!slices.Equal(got.DashboardChecks, []string{board.ID + "/" + retiredDashboardKey}) {
				t.Fatal("old approval survived site changes")
			}
			if _, _, err := back.OpenAgentDashboard(got.Public(), board.ID); !errors.Is(err, ErrTokenPermissionsChanged) {
				t.Fatal("retired approval admitted")
			}
			if change == "delete" {
				board = agentTestBoard(t, back, "board", 8080)
				if got.AllowsDashboard(board) {
					t.Fatal("replacement site inherited a deleted grant")
				}
			}
			newToken, err := back.UpdateAgentTokenWithChecks(tok.ID, got.PermissionVersion(), tok.Scopes, nil, nil, nil,
				AppAccessNone, nil, []string{boardPair(board)})
			if err != nil || !newToken.AllowsDashboard(board) {
				t.Fatal("retired selection could not be explicitly reapproved")
			}
		})
	}
}

func TestAgentDashboardStoreExpiryAndQuarantine(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	board := agentTestBoard(t, s, "board", 8080)
	tok, _ := issueBoardToken(t, s, board)
	s.SetClock(func() time.Time { return tok.ExpiresAt })
	if _, _, err := s.OpenAgentDashboard(tok, board.ID); !errors.Is(err, ErrTokenExpired) {
		t.Fatal("expired credential admitted")
	}
	s.SetClock(time.Now)
	grant, release, err := s.OpenAgentDashboard(tok, board.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	failAfterStateReplacement(t)
	if err := s.UpdateSettings(s.Settings()); !errors.Is(err, errCrash) {
		t.Fatal("did not inject quarantine")
	}
	requireAppRevoked(t, grant.Revoked)
	if _, _, err := s.OpenAgentDashboard(tok, board.ID); !errors.Is(err, ErrStateQuarantined) {
		t.Fatal("quarantined store admitted snapshot")
	}
}

package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
)

func purposeToken(t *testing.T, s *Store, id string) [32]byte {
	t.Helper()
	psk, err := s.DevicePSK(id)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	tok, err := devicecatalog.DerivePurposeToken(psk, s.ServerPublicKey(), id)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func requestPurpose(t *testing.T, s *Store, id, target string) string {
	t.Helper()
	state, err := s.ChangeDevicePurpose(id, purposeToken(t, s, id), devicecatalog.PurposeChange{Target: target})
	if err != nil || state.Request == nil || state.Request.Target != target || state.Purpose == target || !state.Valid() {
		t.Fatalf("request did not stay pending: %v", err)
	}
	return state.Request.ID
}

func TestPurposeInvitationAndScope(t *testing.T) {
	s, _, _ := claimStore(t)
	defer s.Close()
	if _, err := s.AddDeviceForPurpose("old", "legacy"); !errors.Is(err, ErrInvalid) {
		t.Fatal("new legacy invitation")
	}
	if _, err := s.AddDeviceForPurpose("office", "office"); !errors.Is(err, ErrPurposeMode) {
		t.Fatal("office in direct mode")
	}
	home := mustDevice(t, s, "home", true)
	if home.Purpose != "home" {
		t.Fatal("missing default scope")
	}
	p := purposeToken(t, s, home.ID)
	change := devicecatalog.PurposeChange{Target: "office"}
	if _, err := s.ChangeDevicePurpose(home.ID, p, change); !errors.Is(err, ErrPurposeMode) {
		t.Fatal(err)
	}
	set := s.Settings()
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	pending := mustOfficeDevice(t, s, "office", false)
	hash := HashClaimToken(token(t))
	if _, err := s.CreateClaim(pending.ID, ClaimLink, hash, ""); err != nil {
		t.Fatal(err)
	}
	set.ConnectPath = ConnectPathDirect
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeLinkClaim(hash, randKey(t), ""); !errors.Is(err, ErrPurposeMode) {
		t.Fatal(err)
	}
	if _, err := s.CreateClaim(pending.ID, ClaimQR, "", ""); !errors.Is(err, ErrPurposeMode) {
		t.Fatal(err)
	}
	if err := s.ActivateDevice(pending.ID, randKey(t)); !errors.Is(err, ErrPurposeMode) {
		t.Fatal(err)
	}
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	delivered, err := s.ConsumeLinkClaim(hash, randKey(t), "")
	defer delivered.PSK.Zero()
	if err != nil || delivered.Device.Purpose != "office" {
		t.Fatal("purpose not bound at activation", err)
	}
	if _, err := s.ConsumeLinkClaim(hash, randKey(t), ""); !errors.Is(err, ErrClaimUsed) {
		t.Fatal(err)
	}
	defer s.BeginAppSession(home.ID)()
	defer s.BeginAppSession(pending.ID)()
	if s.CanPublish(home.ID) {
		t.Fatal("home can publish")
	}
	service := Service{Name: "SSH", Port: 22, Proto: TCP, TargetPort: 22}
	if _, err := s.AddServiceWithGrants(service, home.ID, []string{pending.ID}); !errors.Is(err, ErrPurposeScope) {
		t.Fatal(err)
	}
	shared, err := s.AddServiceWithGrants(service, pending.ID, []string{home.ID})
	if err != nil {
		t.Fatal(err)
	}
	authorized := func() bool {
		_, _, ok := s.Authorized(home.TunnelIP.Addr(), shared.VirtualIP, shared.Port, shared.Proto)
		return ok
	}
	if !authorized() {
		t.Fatal("initial home grant missing")
	}
	if err = s.RemoveGrant(home.ID, shared.ID); err != nil || authorized() {
		t.Fatal("grant was not withdrawn", err)
	}
	if err = s.AddGrant(home.ID, shared.ID); err != nil || !authorized() {
		t.Fatal(err)
	}
	local := mustService(t, s, "web", 80)
	if err = s.AddGrant(home.ID, local.ID); err != nil {
		t.Fatal(err)
	}
	local.TargetHost = home.TunnelIP.Addr().String()
	if _, err = s.UpdateService(local); !errors.Is(err, ErrPurposeScope) {
		t.Fatal("target change bypassed publication requirement", err)
	}
	r := appCatalog(t, s, home, true)
	if r.Purpose != "home" || len(r.Services) != 2 || r.Services[0].ID != shared.ID || r.Services[1].ID != local.ID {
		t.Fatal("wrong home scope")
	}
	noAppRoutes(t, r)
	id := requestPurpose(t, s, home.ID, "office")
	if _, err := s.DecidePurpose(home.ID, id, "approve", []string{shared.ID}, []string{shared.ApprovalKey()}); err != nil {
		t.Fatal(err)
	}
	r = appCatalog(t, s, home, true)
	if r.Purpose != "office" || len(r.Services) != 1 || r.Services[0].ID != shared.ID || len(r.Routes) != 1 {
		t.Fatal("new scope missing or old access retained")
	}
	if _, _, ok := s.Authorized(home.TunnelIP.Addr(), local.VirtualIP, local.Port, local.Proto); ok {
		t.Fatal("old proxy grant retained")
	}
	providerReq := requestPurpose(t, s, pending.ID, "home")
	if _, err := s.DecidePurpose(pending.ID, providerReq, "approve", []string{}, nil); !errors.Is(err, ErrPurposeProvider) {
		t.Fatal(err)
	}
	id = requestPurpose(t, s, home.ID, "home")
	if _, err := s.DecidePurpose(home.ID, id, "approve", []string{shared.ID}, []string{shared.ApprovalKey()}); err != nil {
		t.Fatal(err)
	}
	r = appCatalog(t, s, home, true)
	noAppRoutes(t, r)
	if !authorized() || s.CanPublish(home.ID) || r.Purpose != "home" || len(r.Services) != 1 || r.Services[0].ID != shared.ID {
		t.Fatal("switch must keep the approved VIP without giving the viewer publication rights")
	}
	in := appCatalog(t, s, pending, true)
	if !slices.Equal(in.Published, []uint16{22}) || len(in.Routes)+len(in.Peers) != 0 {
		t.Fatal("provider must serve the proxy without a peer route to the home viewer")
	}
	if err := s.RemoveGrant(home.ID, shared.ID); err != nil || authorized() {
		t.Fatal("retained withdrawn grant", err)
	}
	noAppRoutes(t, appCatalog(t, s, pending, true))
	if err := s.DeleteService(shared.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DecidePurpose(pending.ID, providerReq, "approve", []string{}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestHomeRecipientRetainsOnlyReviewedPausedGrants(t *testing.T) {
	s, provider, viewer := enhancedStore(t)
	web, err := s.AddServiceWithGrants(Service{Name: "web", Proto: TCP, Port: 80, TargetPort: 8080}, provider.ID, []string{viewer.ID})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.AddServiceWithGrants(Service{Name: "other", Proto: TCP, Port: 443, TargetPort: 8443}, provider.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	set := s.Settings()
	set.ConnectPath = ConnectPathDirect
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	id := requestPurpose(t, s, viewer.ID, "home")
	if _, err := s.DecidePurpose(viewer.ID, id, "approve", []string{other.ID}, []string{other.ApprovalKey()}); !errors.Is(err, ErrPurposeGrants) {
		t.Fatal("paused app cannot receive a new grant", err)
	}
	delta, err := s.DecidePurpose(viewer.ID, id, "approve", []string{web.ID}, []string{web.ApprovalKey()})
	if err != nil || len(delta.Removed)+len(delta.Added) != 0 {
		t.Fatal("reviewed grant was not preserved", err)
	}
	check := func(s *Store, visible bool) {
		t.Helper()
		r := appCatalog(t, s, viewer, true)
		noAppRoutes(t, r)
		_, _, ok := s.Authorized(viewer.TunnelIP.Addr(), web.VirtualIP, web.Port, web.Proto)
		if r.Purpose != "home" || ok != visible {
			t.Fatal("wrong purpose or proxy authorization")
		}
		if visible {
			if len(r.Services) != 1 || r.Services[0].ID != web.ID {
				t.Fatal("missing reviewed app")
			}
		} else if len(r.Services) != 0 {
			t.Fatal("paused app still listed")
		}
	}
	check(s, false)
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	check(s, true)
	s.Close()
	reopened, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	check(reopened, false)
	defer reopened.BeginAppSession(provider.ID)()
	check(reopened, true)
}

func TestPurposeApprovalLifetime(t *testing.T) {
	s, _, clk := claimStore(t)
	defer s.Close()
	set := s.Settings()
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	d := mustDevice(t, s, "user", true)
	other := mustDevice(t, s, "other", true)
	app := mustService(t, s, "web", 80)
	if err := s.AddGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	tok := purposeToken(t, s, d.ID)
	defer clear(tok[:])
	for _, bad := range [][32]byte{catalogToken(t, s, d.ID), purposeToken(t, s, other.ID), {}} {
		if _, err := s.ChangeDevicePurpose(d.ID, bad, devicecatalog.PurposeChange{Target: "office"}); !errors.Is(err, ErrCatalogUnauthorized) {
			t.Fatal("improper bearer accepted")
		}
	}
	submit := func() string { return requestPurpose(t, s, d.ID, "office") }
	stale := func(id string) {
		t.Helper()
		if _, err := s.DecidePurpose(d.ID, id, "approve", []string{app.ID}, []string{app.ApprovalKey()}); !errors.Is(err, ErrPurposeConflict) {
			t.Fatal("stale approval", err)
		}
	}
	check := func(result string) {
		t.Helper()
		state, err := s.DevicePurpose(d.ID, tok)
		if err != nil || state.Purpose != "home" || state.Request != nil || state.Result != result || !state.Valid() {
			t.Fatal("unexpected resolution", result, err)
		}
	}
	id := submit()
	if _, err := s.ChangeDevicePurpose(d.ID, tok, devicecatalog.PurposeChange{Target: "office"}); !errors.Is(err, ErrPurposeConflict) {
		t.Fatal("replaced pending request")
	}
	if _, err := s.ChangeDevicePurpose(d.ID, tok, devicecatalog.PurposeChange{CancelID: id}); err != nil {
		t.Fatal(err)
	}
	check("cancelled")
	id2 := submit()
	stale(id)
	if _, err := s.DecidePurpose(d.ID, id2, "reject", nil, nil); err != nil {
		t.Fatal(err)
	}
	check("rejected")
	id = submit()
	clk.add(24 * time.Hour)
	stale(id)
	check("expired")
	id = submit()
	set.ConnectPath = ConnectPathDirect
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	stale(id)
	check("cancelled")
	if !slices.Equal(s.Grants(), []Grant{{DeviceID: d.ID, ServiceID: app.ID}}) {
		t.Fatal("pending or failed decisions changed grants")
	}
	id = submit()
	if err := s.RemoveGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	stale(id)
	check("cancelled")
	if len(s.Grants()) != 0 {
		t.Fatal("withdrawal undone")
	}
	id = submit()
	if err := s.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	stale(id)
	if _, err := s.DevicePurpose(d.ID, tok); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal("revoked credential")
	}
}

func TestPurposeLegacyAndRestart(t *testing.T) {
	s, dir := open(t)
	d := mustDevice(t, s, "user", true)
	app := mustService(t, s, "web", 80)
	if err := s.AddGrant(d.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	tok := purposeToken(t, s, d.ID)
	defer clear(tok[:])
	s.Close()
	file := filepath.Join(dir, FileName)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	old := bytes.Replace(data, []byte(`"version": 12`), []byte(`"version": 11`), 1)
	if _, _, err := decode(old); err == nil {
		t.Fatal("pre-v12 purpose accepted")
	}
	old = regexp.MustCompile(`"purpose": "home",\s*`).ReplaceAll(old, nil)
	if err := os.WriteFile(file, old, 0600); err != nil {
		t.Fatal(err)
	}
	reopen := func() *Store {
		t.Helper()
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s = reopen()
	if b, err := os.ReadFile(filepath.Join(dir, BackupName)); err != nil || !bytes.Equal(b, old) {
		t.Fatal("no pre-migration backup")
	}
	if r := appCatalog(t, s, d, false); r.Purpose != "legacy" || len(r.Services) != 1 {
		t.Fatal("legacy grant loss")
	}
	id := requestPurpose(t, s, d.ID, "home")
	s.Close()
	s = reopen()
	state, err := s.DevicePurpose(d.ID, tok)
	if err != nil || state.Request == nil || state.Request.ID != id || state.Purpose != "legacy" {
		t.Fatal("pending request lost")
	}
	var wg sync.WaitGroup
	done := make(chan error, 2)
	for range 2 {
		wg.Go(func() { _, err := s.DecidePurpose(d.ID, id, "approve", []string{}, nil); done <- err })
	}
	wg.Wait()
	a, b := <-done, <-done
	if !(a == nil && errors.Is(b, ErrPurposeConflict) || b == nil && errors.Is(a, ErrPurposeConflict)) {
		t.Fatal("approval must commit once")
	}
	s.Close()
	s = reopen()
	defer s.Close()
	state, err = s.DevicePurpose(d.ID, tok)
	if err != nil || state.Request != nil || state.Result != "approved" || state.Purpose != "home" || len(s.Grants()) != 0 {
		t.Fatal("old profile regained permissions after restart")
	}
}

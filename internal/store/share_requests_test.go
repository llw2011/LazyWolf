package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
)

func shareToken(t *testing.T, s *Store, id string) [32]byte {
	t.Helper()
	psk, err := s.DevicePSK(id)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	token, err := devicecatalog.DeriveShareToken(psk, s.ServerPublicKey(), id)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func submitShare(t *testing.T, s *Store, d Device, c devicecatalog.ShareChange) string {
	t.Helper()
	v, err := s.ChangeDeviceShares(d.ID, shareToken(t, s, d.ID), c)
	if err != nil || !v.CanShare {
		t.Fatal("submit share", err)
	}
	for _, a := range v.Items {
		if a.Status == "pending" && a.Name == c.Name {
			return a.ID
		}
	}
	t.Fatal("missing pending share")
	return ""
}

func TestShareRequestsPersistenceAndStop(t *testing.T) {
	s, d, v := enhancedStore(t)
	other := mustOfficeDevice(t, s, "other", true)
	home := mustDevice(t, s, "home", true)
	pending := mustOfficeDevice(t, s, "pending", false)
	changing := mustDevice(t, s, "changing", true)
	requestPurpose(t, s, changing.ID, "office")
	revoked := mustDevice(t, s, "revoked", true)
	if err := s.RevokeDevice(revoked.ID); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(s.dir, FileName)
	before, err := os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	c := devicecatalog.ShareChange{Name: "Files", Kind: "web", Port: 8443}
	beforeGen := s.Generation()
	req := submitShare(t, s, d, c)
	if s.Generation() != beforeGen {
		t.Fatal("pending share should not change network policy")
	}
	if _, err := s.ChangeDeviceShares(home.ID, shareToken(t, s, home.ID), c); !errors.Is(err, ErrShareConflict) {
		t.Fatal(err)
	}
	if _, err := s.ChangeDeviceShares(v.ID, shareToken(t, s, v.ID), devicecatalog.ShareChange{CancelID: req}); !errors.Is(err, ErrShareConflict) {
		t.Fatal(err)
	}
	if _, err := s.DeviceShares(d.ID, purposeToken(t, s, d.ID)); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal(err)
	}
	for _, bad := range [][]string{nil, {}, {"not a device"}, {v.ID, v.ID}, {d.ID}, {pending.ID}, {home.ID, changing.ID}, {revoked.ID}} {
		if _, _, err := s.DecideShare(req, "approve", bad); !errors.Is(err, ErrShareRecipients) {
			t.Fatal("invalid recipients", err)
		}
	}
	if len(s.ShareRequests()) != 1 || len(s.Grants())+len(s.Services()) != 0 {
		t.Fatal("visible before review")
	}
	if b, err := os.ReadFile(main); err != nil || !bytes.Equal(b, before) {
		t.Fatal("staging rewrote production state")
	}
	s.Close()
	s, err = Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if len(s.ShareRequests()) != 1 || s.ShareRequests()[0].ID != req {
		t.Fatal("request not restored")
	}
	if _, _, err := s.DecideShare(req, "approve", []string{v.ID}); !errors.Is(err, ErrShareOffline) {
		t.Fatal("approval routed to offline provider", err)
	}
	defer s.BeginAppSession(d.ID)()
	provider, id, err := s.DecideShare(req, "approve", []string{v.ID, home.ID})
	if err != nil || provider != d.ID || id == "" {
		t.Fatal("approve", err)
	}
	svc, err := s.Service(id)
	if err != nil || svc.Port != 443 || svc.TargetPort != 8443 || svc.TargetHost != d.TunnelIP.Addr().String() || len(s.Grants()) != 2 || len(s.ShareRequests()) != 0 {
		t.Fatal("incorrect publish target", err)
	}
	phone := appCatalog(t, s, home, false)
	noAppRoutes(t, phone)
	if len(phone.Services) != 1 || phone.Services[0].ID != id || phone.Purpose != "home" || s.CanPublish(home.ID) {
		t.Fatal("wrong phone catalog")
	}
	if got := appCatalog(t, s, other, false); len(got.Services) != 0 {
		t.Fatal("unselected device received an application")
	}
	if _, err := s.ChangeDeviceShares(other.ID, shareToken(t, s, other.ID), devicecatalog.ShareChange{StopID: id}); !errors.Is(err, ErrShareConflict) {
		t.Fatal("third party stop", err)
	}
	if _, _, err := s.DecideShare(req, "approve", []string{v.ID}); !errors.Is(err, ErrShareConflict) {
		t.Fatal("stale decision accepted", err)
	}
	ch := watchApp(t, s, v, svc)
	phoneWatch := watchApp(t, s, home, svc)
	out, err := s.ChangeDeviceShares(d.ID, shareToken(t, s, d.ID), devicecatalog.ShareChange{StopID: id})
	if err != nil || len(out.Items) != 1 || out.Items[0].Status != "stopped" || len(s.Grants())+len(s.Services()) != 0 {
		t.Fatal("withdrawal", err)
	}
	for _, watch := range []<-chan struct{}{ch, phoneWatch} {
		select {
		case <-watch:
		default:
			t.Fatal("live session not revoked")
		}
	}
	again, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	out, err = again.DeviceShares(d.ID, shareToken(t, again, d.ID))
	if err != nil || len(out.Items) != 1 || out.Items[0].Status != "stopped" || len(again.ShareRequests()) != 0 {
		t.Fatal("receipt missing", err)
	}
}

func TestShareRequestsCancelExpireAndModeChanges(t *testing.T) {
	s, d, v := enhancedStore(t)
	now := time.Now()
	s.SetClock(func() time.Time { return now })
	c := devicecatalog.ShareChange{Name: "Desktop", Kind: "rdp", Port: 3389}
	submit := func() string { return submitShare(t, s, d, c) }
	rejected := submit()
	if _, _, err := s.DecideShare(rejected, "reject", nil); err != nil {
		t.Fatal(err)
	}
	view, err := s.DeviceShares(d.ID, shareToken(t, s, d.ID))
	if err != nil || len(view.Items) != 1 || view.Items[0].Status != "rejected" {
		t.Fatal("missing rejection", err)
	}
	cancelled := submit()
	if _, err := s.ChangeDeviceShares(d.ID, shareToken(t, s, d.ID), devicecatalog.ShareChange{CancelID: cancelled}); err != nil {
		t.Fatal(err)
	}
	expired := submit()
	now = now.Add(purposeTTL)
	if len(s.ShareRequests()) != 0 {
		t.Fatal("expired request visible")
	}
	view, err = s.DeviceShares(d.ID, shareToken(t, s, d.ID))
	if err != nil || view.Items[0].Status != "expired" {
		t.Fatal("missing expiry", err)
	}
	lostMode := submit()
	settings := s.Settings()
	for _, mode := range []string{ConnectPathDirect, ConnectPathEnhanced} {
		settings.ConnectPath = mode
		if err := s.UpdateSettings(settings); err != nil {
			t.Fatal(err)
		}
	}
	purpose := submit()
	requestPurpose(t, s, d.ID, devicecatalog.PurposeHome)
	view, err = s.DeviceShares(d.ID, shareToken(t, s, d.ID))
	if err != nil || !view.PurposePending || view.CanShare || view.Items[0].Status != "cancelled" {
		t.Fatal("pending role change must invalidate draft", err)
	}
	for _, id := range []string{rejected, cancelled, expired, lostMode, purpose} {
		if _, _, err := s.DecideShare(id, "approve", []string{v.ID}); !errors.Is(err, ErrShareConflict) {
			t.Fatal(err)
		}
	}
	if len(s.ShareRequests()) != 0 || len(s.Grants())+len(s.Services()) != 0 {
		t.Fatal("stale share request accepted")
	}
}

func TestShareRequestsReverseDecisions(t *testing.T) {
	s, d, _ := enhancedStore(t)
	now := time.Now()
	s.SetClock(func() time.Time { return now })
	tok := shareToken(t, s, d.ID)
	defer clear(tok[:])
	reject := func(id string) {
		t.Helper()
		if _, _, err := s.DecideShare(id, "reject", nil); err != nil {
			t.Fatal(err)
		}
	}
	check := func(s *Store, want ...string) {
		t.Helper()
		view, err := s.DeviceShares(d.ID, tok)
		if err != nil || len(view.Items) != len(want) {
			t.Fatal("receipt count", len(view.Items), "want", len(want), err)
		}
		for i, v := range want {
			if got := view.Items[i].Name + ":" + view.Items[i].Status; got != v {
				t.Fatalf("receipt %d = %q, want %q", i, got, v)
			}
		}
	}
	web := devicecatalog.ShareChange{Name: "A", Kind: "web", Port: 443}
	a := submitShare(t, s, d, web)
	b := submitShare(t, s, d, devicecatalog.ShareChange{Name: "B", Kind: "ssh", Port: 22})
	reject(b)
	reject(a)
	check(s, "B:rejected", "A:rejected")
	c := submitShare(t, s, d, devicecatalog.ShareChange{Name: "C", Kind: "rdp", Port: 3389})
	reject(submitShare(t, s, d, devicecatalog.ShareChange{Name: "D", Kind: "web", Port: 80}))
	if _, err := s.ChangeDeviceShares(d.ID, tok, devicecatalog.ShareChange{CancelID: c}); err != nil {
		t.Fatal(err)
	}
	check(s, "A:rejected", "D:rejected", "C:cancelled")
	submitShare(t, s, d, web)
	check(s, "D:rejected", "C:cancelled", "A:pending")
	s.Close()
	reopened, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	check(reopened, "D:rejected", "C:cancelled", "A:pending")
}

func TestShareRequestsFolder(t *testing.T) {
	s, d, v := enhancedStore(t)
	root := t.TempDir()
	c := devicecatalog.ShareChange{Name: "Photos", Kind: "folder", Root: root}
	for _, invalid := range []devicecatalog.ShareChange{
		{Name: "folder", Kind: "folder", Root: "relative"},
		{Name: "folder", Kind: "folder", Root: filepath.VolumeName(root) + string(filepath.Separator)},
		{Name: "folder", Kind: "folder", Root: root, Port: 22},
		{Name: "folder", Kind: "folder", Root: "//other/share"},
		{Name: "app", Kind: "rdp", Port: 22},
		{Name: "app", Kind: "tcp", Port: 4444},
		{Name: "app", Kind: "web", Port: 22},
	} {
		if _, err := s.ChangeDeviceShares(d.ID, shareToken(t, s, d.ID), invalid); !errors.Is(err, ErrInvalid) {
			t.Fatal("unsafe change", err)
		}
	}
	req := submitShare(t, s, d, c)
	if _, _, err := s.DecideShare(req, "approve", []string{v.ID}); !errors.Is(err, ErrShareRecipients) {
		t.Fatal(err)
	}
	_, id, err := s.DecideShare(req, "approve", nil)
	if err != nil {
		t.Fatal(err)
	}
	app, err := s.Service(id)
	if err != nil || !app.IsFolder() || app.FolderDeviceID != d.ID || app.FolderRoot != root || len(s.Grants()) != 0 {
		t.Fatal("invalid folder", err)
	}
	got, err := s.DeviceShares(v.ID, shareToken(t, s, v.ID))
	if err != nil || len(got.Items) != 0 {
		t.Fatal("leaked folder to another device", err)
	}
	if _, err := s.ChangeDeviceShares(v.ID, shareToken(t, s, v.ID), devicecatalog.ShareChange{StopID: id}); !errors.Is(err, ErrShareConflict) {
		t.Fatal("foreign folder stop", err)
	}
	if _, err := s.Service(id); err != nil {
		t.Fatal("original folder disappeared", err)
	}
	if _, err := s.ChangeDeviceShares(d.ID, shareToken(t, s, d.ID), devicecatalog.ShareChange{StopID: id}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); err != nil || len(s.Services()) != 0 {
		t.Fatal("folder stop affected actual files", err)
	}
}

func TestShareRequestsConcurrentDecision(t *testing.T) {
	s, d, v := enhancedStore(t)
	id := submitShare(t, s, d, devicecatalog.ShareChange{Name: "profile", Kind: "ssh", Port: 22})
	tok := shareToken(t, s, d.ID)
	var wg sync.WaitGroup
	var allow, cancel error
	wg.Go(func() { _, _, allow = s.DecideShare(id, "approve", []string{v.ID}) })
	wg.Go(func() { _, cancel = s.ChangeDeviceShares(d.ID, tok, devicecatalog.ShareChange{CancelID: id}) })
	wg.Wait()
	if (allow == nil) == (cancel == nil) || !errors.Is(errors.Join(allow, cancel), ErrShareConflict) {
		t.Fatal("two decisions", allow, cancel)
	}
	if len(s.ShareRequests()) != 0 || len(s.Services()) != len(s.Grants()) || (len(s.Services()) == 1) != (allow == nil) {
		t.Fatal("inconsistent publication")
	}
}

func TestShareRequestsLegacyEditDiscardsQueue(t *testing.T) {
	s, d, v := enhancedStore(t)
	id := submitShare(t, s, d, devicecatalog.ShareChange{Name: "profile", Kind: "ssh", Port: 22})
	if _, err := s.AddService(Service{Name: "other", TargetHost: "127.0.0.1", Proto: TCP, Port: 80, TargetPort: 80}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	restored, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.ShareRequests()) != 1 {
		t.Fatal("unrelated write dropped queue")
	}
	restored.Close()
	p := filepath.Join(s.dir, FileName)
	// Even a v12 rewrite to byte-identical data must invalidate old requests.
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(p, later, later); err != nil {
		t.Fatal(err)
	}
	legacy, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if len(legacy.ShareRequests()) != 0 || len(legacy.Services()) != 1 {
		t.Fatal("stale queue or lost service")
	}
	if _, _, err := legacy.DecideShare(id, "approve", []string{v.ID}); !errors.Is(err, ErrShareConflict) {
		t.Fatal(err)
	}
}

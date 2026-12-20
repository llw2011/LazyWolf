//go:build windows

package desktopui

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/client"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

// Exercise the desktop's real profile, DPAPI and pinned purpose API without
// starting a VPN, a service or a window.
func TestDesktopPurposeRoundTrip(t *testing.T) {
	const device = "dev_0123456789abcdef"
	request := devicecatalog.PurposeRequest{ID: "req_0123456789abcdef", Target: "office", ExpiresAt: time.Now().Add(time.Hour)}
	secrets := client.Secrets{HasPSK: true, PrivateKey: keys.PrivateKey{1}, PresharedKey: keys.PresharedKey{2}}
	defer secrets.Zero()
	server := keys.PublicKey{3}
	token, err := devicecatalog.DerivePurposeToken(secrets.PresharedKey, server, device)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token[:])
	var requests atomic.Int32
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(devicecatalog.DeviceHeader) != device || r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) ||
			r.URL.Path != devicecatalog.PublicAPIPrefix+devicecatalog.PurposePath {
			t.Error("unexpected enrollment, credential or API mount")
			http.Error(w, "", http.StatusUnauthorized)
			return
		}
		state := devicecatalog.PurposeState{Purpose: "home", CanOffice: true}
		var change devicecatalog.PurposeChange
		if r.Method == http.MethodPost {
			if json.NewDecoder(r.Body).Decode(&change) != nil {
				t.Error("unreadable purpose request")
			}
		}
		switch requests.Add(1) {
		case 1:
			if r.Method != http.MethodGet {
				t.Error("opening the purpose page must only read")
			}
		case 2:
			if change != (devicecatalog.PurposeChange{Target: "office"}) {
				t.Error("expected an office request")
			}
			state.Request = &request
		case 3:
			if change != (devicecatalog.PurposeChange{CancelID: request.ID}) {
				t.Error("cancellation was not bound to the displayed request")
			}
			state.Result = "cancelled"
		case 4:
			http.Error(w, "", http.StatusConflict)
			return
		case 5:
			if r.Method != http.MethodGet {
				t.Error("refresh retried a previous mutation")
			}
			state.Purpose, state.Result = "office", "approved"
		case 6:
			if r.Method != http.MethodGet || r.Header.Get("Upgrade") != "" {
				t.Error("watch sent a mutation or tried to upgrade before discovery")
			}
			state.Result = "rejected"
		default:
			t.Error("unexpected extra request")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(state)
	}))
	defer service.Close()
	p := &client.Profile{
		Schema: client.SchemaVersion, Name: "home", DeviceID: device, CatalogVersion: devicecatalog.Version,
		ConsoleOrigin: service.URL, APIPrefix: devicecatalog.PublicAPIPrefix, ConsoleSPKISHA256: tlspin.Of(service.Certificate()).String(),
		MTU: client.DefaultMTU, ServerPublicKey: server, PresharedKey: true, Address: netip.MustParsePrefix("10.66.66.2/32"),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.67.0/24")},
	}
	profile := updateEnrollment{dir: t.TempDir(), name: p.Name}
	dir, err := client.Dir(profile.dir, profile.name)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = client.Save(profile.dir, p); err != nil {
		t.Fatal(err)
	}
	if err = client.SaveSecrets(dir, &secrets); err != nil {
		t.Fatal(err)
	}
	read := func() []byte {
		b, err := os.ReadFile(filepath.Join(dir, client.ProfileFile))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before := read()
	v := purposeView{}.perform(t.Context(), profile, idPurposeRead)
	if !v.allows(idPurposeOffice) || v.allows(idPurposeHome) {
		t.Fatal("home device cannot request office access")
	}
	v = v.perform(t.Context(), profile, idPurposeOffice)
	if v.state.Purpose != "home" || !v.allows(idPurposeCancel) || v.allows(idPurposeOffice) {
		t.Fatal("application changed access before approval or allowed a duplicate")
	}
	v = v.perform(t.Context(), profile, idPurposeCancel)
	_, detail, _ := v.lines()
	if v.state.Result != "cancelled" || v.state.Purpose != "home" || !v.allows(idPurposeOffice) || !strings.Contains(detail, "已撤回") {
		t.Fatal("cancellation did not retain the original purpose")
	}
	v = v.perform(t.Context(), profile, idPurposeOffice)
	if v.ready || v.issue == "" || v.allows(idPurposeOffice) || requests.Load() != 4 {
		t.Fatal("uncertain mutation was replayed or not cleared")
	}
	v = v.perform(t.Context(), profile, idPurposeRead)
	if !v.allows(idPurposeHome) || v.state.Result != "approved" || !bytes.Equal(before, read()) {
		t.Fatal("server decision was ignored or persisted as a local setting")
	}
	// An old host still answers the pinned discovery read. A decision that
	// already landed must win over the request shown by the previous read.
	sub := &purposeSubscription{owner: v.owner}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var decision devicecatalog.PurposeState
	apply := func(s devicecatalog.PurposeState) { decision = s }
	if err := sub.watch(ctx, profile, apply); !errors.Is(err, devicecatalog.ErrUnsupported) || decision.Result != "rejected" {
		t.Fatal("old server result missing from purpose subscription")
	}
	p.DeviceID = "dev_fedcba9876543210"
	if err = client.Save(profile.dir, p); err != nil {
		t.Fatal(err)
	}
	if err := sub.watch(ctx, profile, apply); !errors.Is(err, client.ErrProfile) {
		t.Fatal("a subscription followed a different enrollment")
	}
	if v.perform(t.Context(), profile, idPurposeHome).ready || requests.Load() != 6 {
		t.Fatal("a stale click attempted to change a different enrollment")
	}
}

func TestHiddenDesktopPurpose(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		if enabledNow(a.controls[idPurpose]) {
			return fmt.Errorf("empty profile exposes purpose")
		}
		a.apply(desktop.Snapshot{Revision: 100, Selected: "home", Active: "home", State: desktop.StateConnected,
			Profiles: []desktop.ProfileSummary{{Name: "home"}}})
		a.command(idAdvanced, 0)
		a.command(idPurpose, 0)
		if a.page != "purpose" || a.working || enabledNow(a.controls[idPurposeHome]) {
			return fmt.Errorf("purpose not accessible from an active connection or no data treated as legacy")
		}
		a.purpose = purposeView{ready: true, state: devicecatalog.PurposeState{Purpose: "legacy", CanOffice: true}}
		a.render()
		if !enabledNow(a.controls[idPurposeHome]) || !enabledNow(a.controls[idPurposeOffice]) || enabledNow(a.controls[idPurposeCancel]) {
			return fmt.Errorf("legacy profile cannot apply for either purpose")
		}
		a.purpose.state.Purpose, a.purpose.state.CanOffice = "home", false
		a.render()
		if enabledNow(a.controls[idPurposeHome]) || enabledNow(a.controls[idPurposeOffice]) {
			return fmt.Errorf("unavailable purpose offered")
		}
		a.purpose.state.CanOffice = true
		a.purpose.state.Request = &devicecatalog.PurposeRequest{ID: "req_0123456789abcdef", Target: "office", ExpiresAt: time.Now().Add(time.Hour)}
		a.render()
		title, detail, hint := a.purpose.lines()
		if !strings.Contains(title, "连回家里") || !strings.Contains(detail, "访问与共享") || !strings.Contains(hint, "到期") ||
			!enabledNow(a.controls[idPurposeCancel]) || enabledNow(a.controls[idPurposeOffice]) {
			return fmt.Errorf("pending view cannot distinguish active and requested purposes")
		}
		if err := capture(a, "desktop-purpose-pending"); err != nil {
			return err
		}
		a.working = true
		a.render()
		if enabledNow(a.controls[idPurposeRead]) || enabledNow(a.controls[idPurposeCancel]) {
			return fmt.Errorf("active request allows repeated action")
		}
		a.working = false
		a.render()
		a.command(idBack, 0)
		if a.snapshot.Active != "home" || a.purpose.ready {
			return fmt.Errorf("return lost tunnel or retained stale purpose")
		}
		a.attachBackground("fixture")
		a.startup.read = func() (clientsvc.DesktopView, error) {
			return clientsvc.DesktopView{Profile: "fixture", Phase: "已连接", PID: 42}, nil
		}
		a.apply(desktop.Snapshot{Revision: 101})
		a.command(idAdvanced, 0)
		a.command(idPurpose, 0)
		if !a.managed() || a.page != "purpose" || !enabledNow(a.controls[idPurposeRead]) {
			return fmt.Errorf("tray-managed enrollment has no purpose entry")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHiddenDesktopPurposeEvents(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.apply(desktop.Snapshot{Revision: 100, Selected: "home", Active: "home", State: desktop.StateConnected,
			Profiles: []desktop.ProfileSummary{{Name: "home"}}})
		pending := devicecatalog.PurposeState{Purpose: "office", CanOffice: true, Request: &devicecatalog.PurposeRequest{
			ID: "req_0123456789abcdef", Target: "home", ExpiresAt: time.Now().Add(time.Hour),
		}}
		start := func() (*purposeSubscription, context.Context) {
			ctx, cancel := context.WithCancel(a.ctx)
			sub := &purposeSubscription{cancel: cancel, name: a.snapshot.Selected}
			if a.managed() {
				sub.id = a.backgroundID()
			}
			a.page, a.purpose, a.purposeWatch = "purpose", purposeView{state: pending, ready: true}, sub
			a.render()
			return sub, ctx
		}
		deliver := func(sub *purposeSubscription, state devicecatalog.PurposeState, err error) {
			a.post(func() { a.purposeEvent(sub, state, err) })
			dispatchWindow(a.hwnd, wmUpdate, 0, 0)
		}
		approved := devicecatalog.PurposeState{Purpose: "home", Result: "approved", CanOffice: true}
		old, ctx := start()
		deliver(old, pending, nil)
		if ctx.Err() != nil || !enabledNow(a.controls[idPurposeCancel]) {
			return fmt.Errorf("pending snapshot closed the live page")
		}
		a.command(idPurposeRead, 0)
		if ctx.Err() == nil {
			return fmt.Errorf("refresh retained an obsolete subscription")
		}
		sub, ctx := start()
		deliver(old, approved, nil)
		if a.purpose.state.Request == nil || a.purposeWatch != sub {
			return fmt.Errorf("late result overwrote the refreshed page")
		}
		deliver(sub, approved, nil)
		if ctx.Err() == nil || !enabledNow(a.controls[idPurposeOffice]) || enabledNow(a.controls[idPurposeCancel]) ||
			a.purpose.state != approved || a.snapshot.Active != "home" {
			return fmt.Errorf("approval did not update controls in place")
		}
		a.goHome()
		a.attachBackground("fixture")
		a.apply(desktop.Snapshot{Revision: 101})
		for _, result := range []string{"rejected", "cancelled", "expired"} {
			sub, ctx = start()
			state := devicecatalog.PurposeState{Purpose: "office", Result: result, CanOffice: true}
			deliver(sub, state, nil)
			if ctx.Err() == nil || a.purpose.state != state || !a.managed() ||
				!enabledNow(a.controls[idPurposeHome]) || enabledNow(a.controls[idPurposeCancel]) {
				return fmt.Errorf("managed %s result was not rendered", result)
			}
		}
		sub, ctx = start()
		deliver(sub, devicecatalog.PurposeState{}, devicecatalog.ErrUnsupported)
		if ctx.Err() == nil || !enabledNow(a.controls[idPurposeRead]) || !enabledNow(a.controls[idPurposeCancel]) ||
			!strings.Contains(a.notice, "刷新状态") {
			return fmt.Errorf("manual fallback not available on older servers")
		}
		sub, ctx = start()
		a.command(idBack, 0)
		deliver(sub, approved, nil)
		if ctx.Err() == nil || a.page != "settings" || a.purpose.ready {
			return fmt.Errorf("leaving the page retained a subscription")
		}
		sub, ctx = start()
		a.attachBackground("different")
		a.apply(desktop.Snapshot{Revision: 102})
		deliver(sub, approved, nil)
		if ctx.Err() == nil || a.purpose.ready || enabledNow(a.controls[idPurposeCancel]) {
			return fmt.Errorf("a different managed profile received a decision")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPurposeSeparatesReceivingFromSharing(t *testing.T) {
	v := purposeView{ready: true, state: devicecatalog.PurposeState{Purpose: "home", CanOffice: true}}
	_, detail, hint := v.lines()
	if !strings.Contains(detail, "管理员授权的应用") || !strings.Contains(hint, "只有分享本机应用") || !v.allows(idPurposeOffice) {
		t.Fatal("receiving authorized apps must not require a purpose change")
	}
	v.state.Purpose = "office"
	title, detail, hint := v.lines()
	if !strings.Contains(title, "访问与共享") || !strings.Contains(detail, "申请分享本机应用") || !strings.Contains(hint, "停止分享本机应用") {
		t.Fatal("the sharing role must distinguish local publication from authorized access")
	}
	v.state.Purpose, v.state.CanOffice = "home", false
	_, _, hint = v.lines()
	if !strings.Contains(hint, "家庭主机") || v.allows(idPurposeOffice) {
		t.Fatal("direct mode should only offer host-provided apps")
	}
}

func TestPurposeResultHints(t *testing.T) {
	for result, word := range map[string]string{"approved": "已批准", "rejected": "未通过", "cancelled": "已取消", "expired": "已过期"} {
		v := purposeView{ready: true, state: devicecatalog.PurposeState{Purpose: "office", Result: result}}
		_, text, _ := v.lines()
		if !strings.Contains(text, word) || v.allows(idPurposeOffice) || !v.allows(idPurposeHome) {
			t.Errorf("bad %s feedback or unexpected available actions", result)
		}
	}
	paused := purposeView{ready: true, state: devicecatalog.PurposeState{Purpose: "office"}}
	_, detail, hint := paused.lines()
	if !strings.Contains(detail, "已暂停") || !strings.Contains(hint, "家庭主机") {
		t.Fatal("missing paused workspace explanation")
	}
	if !strings.Contains(purposeIssue(devicecatalog.ErrUnsupported, false), "更新") {
		t.Error("old server needs an upgrade hint")
	}
}

//go:build windows

package desktopui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
)

func TestPublishLocalRows(t *testing.T) {
	local := map[int]uint16{}
	for _, p := range store.BridgePorts() {
		local[int(p)] = p
	}
	local[3389] = 6930
	s := devicecatalog.ShareState{Purpose: "office", CanOffice: true, CanShare: true, Online: true}
	items := publishRows(s, local)
	if len(items) != len(local)+1 || items[len(local)].Kind != "folder" {
		t.Fatal("missing local service or directory picker")
	}
	v := publishView{state: s, local: local}
	for _, item := range items[:len(local)] {
		spec := devicecatalog.ShareChange{Name: item.Name, Kind: item.Kind, Port: item.Port}
		if !spec.Valid() || !strings.Contains(v.explanation(item), fmt.Sprint(local[item.Port])) {
			t.Errorf("unsupported or mislabeled item %v", item)
		}
	}
	folder := devicecatalog.ShareItem{ID: "svc_0123456789abcdef", Name: "资料", Kind: "folder", Root: filepath.Join("Drive", "资料"), Status: "active"}
	pending := devicecatalog.ShareItem{ID: "shr_0123456789abcdef", Name: "我的桌面", Kind: "rdp", Port: 3389, Status: "pending"}
	s.Items = []devicecatalog.ShareItem{folder, pending}
	items = publishRows(s, local)
	if len(items) != len(local)+2 || items[0] != folder || items[1] != pending {
		t.Fatal("duplicate pending entry or missing existing share")
	}
	s.CanShare = false
	if len(publishRows(s, local)) != 2 {
		t.Fatal("an offline device can still propose a new share")
	}
	if !strings.Contains(publishIssue(devicecatalog.ErrUnsupported, false), "更新") {
		t.Fatal("a legacy host should be updated, not installed locally")
	}
}

func TestPublishPausedGrants(t *testing.T) {
	v := publishView{state: devicecatalog.ShareState{Purpose: "office", CanOffice: true, Online: true, PurposePending: true}, local: map[int]uint16{22: 22}}
	f := devicecatalog.ShareItem{Kind: "folder", Status: "active"}
	app := devicecatalog.ShareItem{Kind: "ssh", Status: "active", Port: 22, Recipients: 2}
	if v.paused(app) || v.paused(f) {
		t.Fatal("purpose request should not pause existing grants")
	}
	v.state.CanOffice = false
	if !strings.Contains(v.status(app), "保留 2 台授权") || v.paused(f) {
		t.Fatal("direct mode displayed the wrong grant status")
	}
	v.state.Online = false
	if !v.paused(f) || !v.paused(app) {
		t.Fatal("offline provider shown as active")
	}
	v.state.CanOffice, v.state.Online = true, true
	v.local = nil
	if !v.paused(app) || v.paused(f) {
		t.Fatal("missing listener displayed as usable")
	}
	_, _, hint := (purposeView{ready: true, state: devicecatalog.PurposeState{Purpose: "office", CanOffice: true, Result: "approved"}}).lines()
	if !strings.Contains(hint, "文件夹授权不变") {
		t.Fatal("missing folder scope hint")
	}
}

func TestPublishDefaultName(t *testing.T) {
	if name := publishDefaultName("书房", "远程终端"); name != "书房 · 远程终端" {
		t.Error(name)
	}
	for _, test := range [][2]string{{"", "网页"}, {strings.Repeat("🌴", 64), "远程终端"}, {"电脑", strings.Repeat("🌴", 64)}, {"电脑", "共享\n目录"}} {
		name := publishDefaultName(test[0], test[1])
		d := devicecatalog.ShareChange{Name: name, Port: 22, Kind: "ssh"}
		if !d.Valid() || strings.Contains(name, "�") || len(utf16.Encode([]rune(name))) > 64 {
			t.Fatal("invalid prefilled name")
		}
	}
	v := publishView{state: devicecatalog.ShareState{Items: []devicecatalog.ShareItem{
		{Status: "pending", Name: "Desk", Kind: "rdp", Port: 3389},
		{Status: "active", Name: "资料", Kind: "folder", Root: "D:/Docs"},
		{Status: "cancelled", Name: "旧应用", Kind: "web", Port: 80},
	}}}
	if !v.duplicate(devicecatalog.ShareChange{Name: "DESK"}) || !v.duplicate(devicecatalog.ShareChange{Root: "d:/docs"}) ||
		v.duplicate(devicecatalog.ShareChange{Name: "旧应用", Kind: "web", Port: 80}) {
		t.Error("duplicate handling did not match active or pending items")
	}
}

func TestPublishRejectPrivateDirectories(t *testing.T) {
	root := t.TempDir()
	if !publishFolderOK(root, "") {
		t.Fatal("ordinary local folder rejected")
	}
	for _, name := range []string{".ssh", "AppData"} {
		p := filepath.Join(root, name)
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		if publishFolderOK(p, "") {
			t.Fatal("allowed private folder")
		}
	}
	for _, p := range []string{"", filepath.VolumeName(root) + string(filepath.Separator), "relative", "//remote/private", root} {
		if publishFolderOK(p, root) {
			t.Fatal("allowed an unsafe location")
		}
	}
}

func TestHiddenPublishFlow(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.apply(desktop.Snapshot{Revision: 100, Selected: "home", Active: "home", State: desktop.StateConnected, Profiles: []desktop.ProfileSummary{{Name: "home"}}})
		a.command(idShare, 0)
		if a.page != "publish" || enabledNow(a.controls[idHostAction]) || !enabledNow(a.controls[idPublishRead]) {
			return errors.New("sharing must not open a local host installer")
		}
		show := func(s devicecatalog.ShareState) {
			a.setPublishItems(s, devicecatalog.ShareChange{})
			a.render()
		}
		s := devicecatalog.ShareState{Purpose: "home", CanOffice: true, Online: true, DeviceName: "书房"}
		show(s)
		if !enabledNow(a.controls[idPublishPurpose]) || textOf(a.controls[idPublishPurpose], 64) != "申请访问与共享" || enabledNow(a.controls[idPublishAction]) {
			return errors.New("home invite bypassed purpose approval")
		}
		a.command(idPublishPurpose, 0)
		if a.page != "purpose" || !a.fromPublish {
			return errors.New("cannot request office")
		}
		a.command(idBack, 0)
		if a.page != "publish" {
			return errors.New("purpose back lost share page")
		}
		s.Purpose, s.PurposePending = "office", true
		show(s)
		if !strings.Contains(a.publish.hint(), "审批") || enabledNow(a.controls[idPublishAction]) {
			return errors.New("pending purpose allows a share")
		}
		s.PurposePending, s.CanShare = false, true
		a.publish.local = map[int]uint16{3389: 6930, 80: 80}
		show(s)
		if !enabledNow(a.controls[idPublishAction]) || a.publish.current().Port != 3389 {
			return errors.New("no local services")
		}
		if err := capture(a, "publish-local"); err != nil {
			return err
		}
		a.command(idPublishAction, 0)
		if a.publish.draft == nil || a.publish.draft.Port != 3389 || !enabledNow(a.controls[idPublishName]) ||
			textOf(a.controls[idPublishName], 64) != "书房 · 远程桌面" {
			return errors.New("local port must remain on this device")
		}
		setText(a.controls[idPublishName], " ")
		if enabledNow(a.controls[idPublishAction]) {
			return errors.New("empty name allowed")
		}
		setText(a.controls[idPublishName], "我的桌面")
		if textOf(a.controls[idPublishName], 64) != "我的桌面" || !enabledNow(a.controls[idPublishAction]) {
			return errors.New("renamed application did not enable submission")
		}
		if err := capture(a, "publish-confirm"); err != nil {
			return err
		}
		a.command(idBack, 0)
		if a.page != "publish" || a.publish.draft != nil {
			return errors.New("back did not clear draft")
		}
		pending := devicecatalog.ShareItem{ID: "shr_0123456789abcdef", Name: "我的桌面", Kind: "rdp", Port: 3389, Status: "pending", ExpiresAt: time.Now().Add(time.Hour)}
		s.Items = []devicecatalog.ShareItem{pending}
		show(s)
		label := func() string { return textOf(a.controls[idPublishAction], 64) }
		if label() != "撤回申请" {
			return errors.New("missing withdrawal")
		}
		if a.primaryAction(idPublishList) != 0 {
			return errors.New("a list Enter key must not withdraw a request")
		}
		ctx, cancel := context.WithCancel(a.ctx)
		sub := &purposeSubscription{name: "home", cancel: cancel}
		a.publish.watch = sub
		s.Items = []devicecatalog.ShareItem{{ID: "svc_abcdef0123456789", Name: pending.Name, Kind: pending.Kind, Port: pending.Port, Status: "active", Recipients: 2}}
		a.publishEvent(sub, s, nil)
		if label() != "停止共享" || !strings.Contains(a.notice, "2 台设备") {
			return errors.New("approval did not refresh the selected item")
		}
		if err := capture(a, "publish-active"); err != nil {
			return err
		}
		a.working = true
		a.render()
		if enabledNow(a.controls[idPublishRead]) || enabledNow(a.controls[idPublishAction]) {
			return errors.New("concurrent action allowed")
		}
		a.working = false
		a.render()
		a.command(idBack, 0)
		a.publishEvent(sub, s, nil)
		if ctx.Err() == nil || a.page != "home" || a.publish.watch != nil || len(a.publish.rows) != 0 || a.snapshot.Active != "home" {
			return errors.New("leaving must close the subscription but keep the connection")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHiddenPublishManaged(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		a.attachBackground("fixture")
		a.apply(desktop.Snapshot{Revision: 100})
		a.command(idShare, 0)
		if !a.managed() || a.page != "publish" {
			return errors.New("managed tunnel cannot open sharing")
		}
		ctx, cancel := context.WithCancel(a.ctx)
		sub := &purposeSubscription{name: a.snapshot.Selected, id: a.backgroundID(), cancel: cancel}
		a.publish.watch = sub
		a.publish.local = map[int]uint16{80: 80}
		s := devicecatalog.ShareState{CanOffice: true, CanShare: true, Purpose: "office", Online: true}
		a.publishEvent(sub, s, nil)
		a.command(idPublishAction, 0)
		if a.publish.draft == nil {
			return errors.New("missing draft")
		}
		s.CanShare, s.PurposePending = false, true
		a.publishEvent(sub, s, nil)
		if a.publish.draft != nil || enabledNow(a.controls[idPublishAction]) {
			return errors.New("lost sharing capability left a stale draft")
		}
		a.attachBackground("different")
		a.apply(desktop.Snapshot{Revision: 101})
		s.CanShare, s.PurposePending = true, false
		a.publishEvent(sub, s, nil)
		if ctx.Err() == nil || a.publish.state.CanShare || a.publish.watch != nil || len(a.publish.rows) > 0 {
			return errors.New("new profile accepted old sharing state")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

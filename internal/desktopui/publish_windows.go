//go:build windows

package desktopui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf16"
	"unsafe"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
)

// Publishing belongs to the selected enrollment. None of these actions
// install a host, launch another console or adjust the computer's firewall.
const (
	idPublishList = 240 + iota
	idPublishName
	idPublishRead
	idPublishAction
	idPublishPurpose
)

type publishView struct {
	owner    client.EnrollmentID
	state    devicecatalog.ShareState
	rows     []devicecatalog.ShareItem
	local    map[int]uint16
	selected int
	draft    *devicecatalog.ShareChange
	watch    *purposeSubscription
	issue    string
}

func (v *publishView) current() devicecatalog.ShareItem {
	if v.selected < 0 || v.selected >= len(v.rows) {
		return devicecatalog.ShareItem{}
	}
	return v.rows[v.selected]
}

func (v *publishView) primary() bool {
	return v.draft != nil || v.current().Status == ""
}

// Use only the name already registered with the selected network. Never
// send the Windows computer name or user name to make a label unique.
func publishDefaultName(device, label string) string {
	device = strings.TrimSpace(device)
	label = strings.TrimSpace(label)
	// Leave room for the actual app name, including UTF-16 surrogate pairs.
	short := func(s string, limit int) string {
		n := 0
		for i, r := range s {
			n += utf16.RuneLen(r)
			if n > limit || unicode.IsControl(r) {
				return strings.TrimSpace(s[:i])
			}
		}
		return s
	}
	label = short(label, 64)
	if label == "" {
		label = "文件夹"
	}
	prefix := short(device, 64-3-len(utf16.Encode([]rune(label))))
	if prefix == "" {
		return label
	}
	return prefix + " · " + label
}

func (v *publishView) duplicate(change devicecatalog.ShareChange) bool {
	for _, item := range v.state.Items {
		if item.Status != "pending" && item.Status != "active" {
			continue
		}
		if strings.EqualFold(change.Name, item.Name) || change.Root != "" && strings.EqualFold(change.Root, item.Root) ||
			change.Port != 0 && change.Port == item.Port {
			return true
		}
	}
	return false
}

func (v *publishView) stop() {
	if v.watch != nil {
		v.watch.cancel()
		v.watch = nil
	}
}

func (a *application) discardDraft() {
	if a.publish.draft != nil {
		a.publish.draft = nil
		setText(a.controls[idPublishName], "")
	}
}

func (a *application) clearPublish(issue string) {
	a.publish.stop()
	a.discardDraft()
	a.publish = publishView{issue: issue}
	sendMessage.Call(a.controls[idPublishList], 0x184, 0, 0)
}

func (a *application) publishMatches(name, id string) bool {
	return a.page == "publish" && !a.closing && name == a.snapshot.Selected &&
		a.managed() == (id != "") && (id == "" || id == a.backgroundID())
}

func (a *application) checkPublishWatch() {
	v := &a.publish
	if a.page != "publish" || a.closing {
		if v.watch != nil || v.state.Purpose != "" || v.issue != "" {
			a.clearPublish("")
		}
	} else if sub := v.watch; sub != nil && (!a.publishMatches(sub.name, sub.id) || sub.owner != v.owner) {
		a.clearPublish("连接已变更，请重新检测。")
	}
}

func (a *application) openPublish() {
	if a.page == "publish" || a.working || a.closing || a.startupChanged() {
		return
	}
	if a.snapshot.Selected == "" {
		a.goHome()
		a.setNotice("请先加入要分享应用的网络。")
		a.render()
		return
	}
	a.page = "publish"
	a.setNotice("")
	a.publishRequest(devicecatalog.ShareChange{})
}

func detectShares() map[int]uint16 {
	ports := make(map[int]uint16)
	for _, port := range sharePorts {
		if local := client.ShareListener(uint16(port)); local != 0 {
			ports[port] = local
		}
	}
	return ports
}

func publishIssue(err error, changing bool) string {
	switch {
	case errors.Is(err, client.ErrProfile):
		return "请使用最初接受邀请的 Windows 账户和连接。"
	case errors.Is(err, devicecatalog.ErrShareConflict):
		return "名称可能已被使用，或共享状态已变化。请重新检测，必要时换个名称。"
	case errors.Is(err, devicecatalog.ErrShareInvalid):
		return "请检查名称、文件夹或本机应用是否可用。"
	case errors.Is(err, errPublishFolder), errors.Is(err, errPublishListener):
		return err.Error()
	}
	return strings.ReplaceAll(purposeIssue(err, changing), "刷新状态", "重新检测")
}

var errPublishListener = errors.New("应用已停止或端口已变更，请启动应用后重新检测。")

func (a *application) publishRequest(change devicecatalog.ShareChange) {
	if a.working || a.closing || a.page != "publish" {
		return
	}
	v := &a.publish
	v.stop()
	if a.hidden {
		// Native UI tests never inspect local listeners or credentials.
		a.render()
		return
	}
	dir, name, managed := a.startup.data, a.snapshot.Selected, a.managed()
	id := ""
	if managed {
		id = a.backgroundID()
		if id == "" {
			a.clearPublish(publishIssue(client.ErrProfile, false))
			a.render()
			return
		}
	}
	label := "正在检查本机应用…"
	switch {
	case change.CancelID != "":
		label = "正在撤回申请…"
	case change.StopID != "":
		label = "正在停止共享…"
	case change.Kind != "":
		label = "正在提交申请…"
	}
	changing := change != (devicecatalog.ShareChange{})
	owner, local := v.owner, v.local[change.Port]
	var result devicecatalog.ShareState
	var profile updateEnrollment
	var ports map[int]uint16
	a.workResult(label, func() error {
		profile = selectedEnrollment(dir, name, id)
		if profile.id != id || !profile.readable() {
			return client.ErrProfile
		}
		src, actual, err := client.DesktopShareSource(profile.dir, profile.name)
		if err != nil {
			return err
		}
		defer src.Clear()
		if changing && (owner != actual || !change.Valid()) {
			return client.ErrProfile
		}
		owner = actual
		ports = detectShares()
		if changing {
			// Re-check on submission. Never turn a moved/closed listener
			// into a request for its replacement or a different directory.
			if change.Port != 0 && (local == 0 || ports[change.Port] != local) {
				return errPublishListener
			}
			if change.Kind == "folder" && !publishFolderOK(change.Root, profile.dir) {
				return errPublishFolder
			}
			result, err = devicecatalog.ChangeShares(a.ctx, src, change)
		} else {
			result, err = devicecatalog.FetchShares(a.ctx, src)
		}
		return err
	}, func(err error) {
		if !a.publishMatches(name, id) {
			a.clearPublish("连接已变更，请重新检测。")
			return
		}
		if err != nil {
			// Never repeat a write when the server response is lost.
			a.clearPublish(publishIssue(err, changing))
			return
		}
		a.discardDraft()
		a.publish.owner, a.publish.local, a.publish.issue = owner, ports, ""
		a.setPublishItems(result, change)
		a.watchShares(profile)
		switch {
		case change.Kind != "":
			a.toast("已提交，等待管理员批准")
		case change.CancelID != "":
			a.toast("申请已撤回")
		case change.StopID != "":
			a.toast("已停止共享")
		}
		a.render()
		if len(a.publish.rows) != 0 {
			a.focus(idPublishList)
		} else if result.CanOffice {
			a.focus(idPublishPurpose)
		} else {
			a.focus(idPublishRead)
		}
	})
}

// Each subscription belongs to one open view and one device identity. An
// out-of-order event must never overwrite a newer view or user's action.
func (a *application) watchShares(profile updateEnrollment) {
	ctx, cancel := context.WithCancel(a.ctx)
	sub := &purposeSubscription{cancel: cancel, name: a.snapshot.Selected, id: profile.id, owner: a.publish.owner}
	a.publish.watch = sub
	go func() {
		err := watchShareProfile(ctx, profile, sub.owner, func(s devicecatalog.ShareState) {
			a.post(func() { a.publishEvent(sub, s, nil) })
		})
		if ctx.Err() == nil {
			a.post(func() { a.publishEvent(sub, devicecatalog.ShareState{}, err) })
		}
	}()
}

func watchShareProfile(ctx context.Context, profile updateEnrollment, expected client.EnrollmentID, apply func(devicecatalog.ShareState)) error {
	if !profile.readable() {
		return client.ErrProfile
	}
	src, owner, err := client.DesktopShareSource(profile.dir, profile.name)
	if err != nil {
		return err
	}
	defer src.Clear()
	if owner != expected {
		return client.ErrProfile
	}
	return devicecatalog.WatchShares(ctx, src, apply)
}

func (a *application) publishEvent(sub *purposeSubscription, state devicecatalog.ShareState, err error) {
	if sub == nil || sub != a.publish.watch || !a.publishMatches(sub.name, sub.id) || a.working {
		return
	}
	if errors.Is(err, devicecatalog.ErrUnsupported) {
		// A successfully fetched list can still be managed if an older
		// reverse proxy blocks upgrades. Keep the enrollment checks active.
		sub.cancel()
		a.setNotice("无法自动获取审批结果，请点「重新检测」。")
	} else if err != nil || state.Purpose == "" {
		a.clearPublish(publishIssue(err, false))
	} else {
		before := a.publish.current()
		a.setPublishItems(state, devicecatalog.ShareChange{})
		if next := a.publish.current(); before.Status == "pending" && next.Status != "pending" && next.ID != "" &&
			(next.ID == before.ID || next.Status == "active" && next.Name == before.Name && next.Port == before.Port && next.Root == before.Root) {
			a.toast("「" + next.Name + "」" + a.publish.status(next))
		}
	}
	a.render()
}

func (a *application) publishCommand(id, event int) {
	if a.page != "publish" || a.closing || a.working || a.snapshot.Busy || a.disconnecting {
		return
	}
	v := &a.publish
	if id == idPublishList && event == 1 {
		idx, _, _ := sendMessage.Call(a.controls[id], 0x188, 0, 0)
		v.selected = int(int32(idx))
		a.setNotice("")
		a.render()
		return
	}
	if id == idPublishName && event == 0x300 {
		a.setNotice("")
		a.render()
		return
	}
	if id == idPublishList && event == 2 && v.primary() {
		id, event = idPublishAction, 0
	}
	if event != 0 || a.startupChanged() {
		return
	}
	switch id {
	case idPublishRead:
		a.publishRequest(devicecatalog.ShareChange{})
	case idPublishPurpose:
		if v.state.Purpose == devicecatalog.PurposeOffice && !v.state.PurposePending {
			a.goHome()
			a.focus(idConnect)
			return
		}
		a.fromPublish = true
		a.page, a.purpose = "purpose", purposeView{}
		a.setNotice("")
		a.purposeAction(idPurposeRead)
	case idPublishAction:
		if v.draft != nil {
			change := *v.draft
			change.Name = strings.TrimSpace(textOf(a.controls[idPublishName], 64))
			if v.duplicate(change) {
				a.setNotice("已有同名应用或相同的共享申请，请检查列表或换个名称。")
				a.render()
			} else if change.Valid() && v.state.CanShare {
				a.publishRequest(change)
			} else {
				a.setNotice("请检查应用名称和共享状态。")
				a.render()
			}
			return
		}
		item := v.current()
		if item.Name == "" {
			return
		}
		switch item.Status {
		case "pending":
			a.publishRequest(devicecatalog.ShareChange{CancelID: item.ID})
		case "active":
			if a.hidden {
				return
			}
			body := fmt.Sprintf("停止共享「%s」？\n\n将同时从管理后台移除该共享和原有授权。本机应用和文件会保留。", item.Name)
			ok, _, _ := messageBox.Call(a.hwnd, uintptr(unsafe.Pointer(utf(body))), uintptr(unsafe.Pointer(utf("停止共享"))), 0x124)
			if ok == 6 && !a.startupChanged() && a.page == "publish" {
				if a.publish.current() != item || a.snapshot.Busy || a.disconnecting {
					a.setNotice("共享状态已变更，请核对后再试。")
					a.render()
					return
				}
				a.publishRequest(devicecatalog.ShareChange{StopID: item.ID})
			}
		case "":
			if !v.state.CanShare {
				return
			}
			d := devicecatalog.ShareChange{Name: item.Name, Port: item.Port, Kind: item.Kind}
			if item.Kind == "folder" {
				if a.hidden {
					return
				}
				root, err := pickPublishFolder(a.hwnd)
				if a.closing || a.page != "publish" || a.startupChanged() || !v.state.CanShare || v.current() != item {
					return
				}
				if err != nil {
					a.setNotice(err.Error())
					a.render()
					return
				}
				if root == "" {
					return
				}
				d.Name, d.Root = filepath.Base(root), root
			}
			d.Name = publishDefaultName(v.state.DeviceName, d.Name)
			v.draft = &d
			a.setNotice("")
			setText(a.controls[idPublishName], d.Name)
			a.render()
			a.focus(idPublishName)
			sendMessage.Call(a.controls[idPublishName], 0xb1, 0, ^uintptr(0))
		}
	}
}

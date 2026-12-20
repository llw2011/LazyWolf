//go:build windows

package desktopui

import (
	"context"
	"errors"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

const (
	idPurpose = 125 + iota
	idPurposeRead
	idPurposeHome
	idPurposeOffice
	idPurposeCancel
)

const (
	accessAndShare        = "访问与共享"
	requestAccessAndShare = "申请" + accessAndShare
)

// Purpose is a server decision. This page never edits the local profile,
// opens another tunnel or adds services to the current connection.
type purposeView struct {
	state     devicecatalog.PurposeState
	owner     client.EnrollmentID
	ready     bool
	withdrawn bool
	issue     string
}

func purposeLabel(p string) string {
	switch p {
	case devicecatalog.PurposeHome:
		return "连回家里"
	case devicecatalog.PurposeOffice:
		return accessAndShare
	case "", devicecatalog.PurposeLegacy:
		return "原有连接"
	}
	return ""
}

func (v purposeView) allows(action int) bool {
	if action == idPurposeRead {
		return true
	}
	if !v.ready || purposeLabel(v.state.Purpose) == "" {
		return false
	}
	if r := v.state.Request; r != nil {
		return action == idPurposeCancel && r.ID != ""
	}
	switch action {
	case idPurposeHome:
		return v.state.Purpose != devicecatalog.PurposeHome
	case idPurposeOffice:
		return v.state.CanOffice && v.state.Purpose != devicecatalog.PurposeOffice
	}
	return false
}

func (v purposeView) lines() (string, string, string) {
	if !v.ready {
		return "暂时无法查看用途", "", v.issue
	}
	s := v.state
	title := "当前用途  ·  " + purposeLabel(s.Purpose)
	if r := s.Request; r != nil {
		detail := "申请" + purposeLabel(r.Target) + "，等待管理员批准"
		hint := "仍按原授权访问。"
		if r.Target == devicecatalog.PurposeHome {
			hint = "批准后将停止分享本机应用，AI 助手的文件夹授权不变。"
		}
		if !r.ExpiresAt.IsZero() {
			hint += "申请于 " + r.ExpiresAt.Local().Format("1 月 2 日 15:04") + " 到期。"
		}
		return title, detail, hint
	}
	detail := "可以使用管理员授权的应用"
	if s.Purpose == devicecatalog.PurposeOffice {
		detail = "可以使用已授权的应用，也可以申请分享本机应用"
	}
	switch s.Result {
	case "approved":
		detail = "申请已批准，按新授权访问应用"
	case "rejected":
		detail = "申请未通过，当前用途不变"
	case "cancelled":
		if v.withdrawn {
			detail = "申请已撤回，当前用途不变"
		} else {
			detail = "申请已取消，当前用途不变"
		}
	case "expired":
		detail = "申请已过期，当前用途不变"
	}
	hint := "切换用途需管理员批准。"
	if s.Purpose == devicecatalog.PurposeOffice {
		hint = "改为「连回家里」后将停止分享本机应用，AI 助手的文件夹授权不变。"
	} else if s.Purpose == devicecatalog.PurposeHome {
		hint = "只有分享本机应用才需要申请「" + accessAndShare + "」。"
	}
	if s.Result == "cancelled" && !v.withdrawn && s.Purpose != devicecatalog.PurposeOffice {
		hint = "请确认应用授权后再申请。"
	}
	if !s.CanOffice {
		if s.Result == "" {
			detail = "设备间共享已暂停"
		}
		hint = "目前仅可使用家庭主机提供的已授权应用。"
		if s.Purpose == devicecatalog.PurposeOffice {
			hint += "AI 助手的文件夹授权不变。"
		}
	}
	return title, detail, hint
}

func purposeIssue(err error, changing bool) string {
	switch {
	case errors.Is(err, devicecatalog.ErrUnsupported):
		return "请联系管理员更新懒狼服务端。"
	case errors.Is(err, devicecatalog.ErrAuth):
		return "这台设备未获授权，请联系管理员。"
	case errors.Is(err, devicecatalog.ErrThrottled):
		return "操作太频繁，请稍后刷新状态。"
	case errors.Is(err, tlspin.ErrMismatch):
		return "无法验证服务器身份，请联系管理员。"
	case changing:
		return "未能确认操作结果，请刷新状态。"
	default:
		return "暂时无法读取服务器回复，请稍后刷新状态。"
	}
}

func (v purposeView) perform(ctx context.Context, profile updateEnrollment, action int) purposeView {
	if !v.allows(action) || !profile.readable() {
		return purposeView{issue: "连接已变更，请刷新状态。"}
	}
	source, owner, err := client.DesktopPurposeSource(profile.dir, profile.name)
	if err != nil {
		if profile.id != "" {
			return purposeView{issue: "请使用最初添加连接的 Windows 账户重试。"}
		}
		return purposeView{issue: "请选用通过邀请加入的连接。"}
	}
	defer source.Clear()
	var state devicecatalog.PurposeState
	if action == idPurposeRead {
		state, err = devicecatalog.FetchPurpose(ctx, source)
	} else {
		if owner != v.owner {
			return purposeView{issue: "连接已变更，请刷新状态。"}
		}
		var target, cancelID string
		switch action {
		case idPurposeHome:
			target = devicecatalog.PurposeHome
		case idPurposeOffice:
			target = devicecatalog.PurposeOffice
		case idPurposeCancel:
			cancelID = v.state.Request.ID
		}
		state, err = devicecatalog.ChangePurpose(ctx, source, target, cancelID)
	}
	if err != nil {
		// A lost response is not a failed mutation. Never replay the change
		// or offer another one until a fresh read confirms the current state.
		return purposeView{issue: purposeIssue(err, action != idPurposeRead)}
	}
	return purposeView{state: state, owner: owner, ready: true, withdrawn: action == idPurposeCancel && state.Result == "cancelled"}
}

// This subscription belongs to the open page, not to the tunnel or tray.
// A new read or mutation replaces it, even when the profile name is unchanged.
type purposeSubscription struct {
	cancel   context.CancelFunc
	name, id string
	owner    client.EnrollmentID
}

func (a *application) stopPurposeWatch() {
	if sub := a.purposeWatch; sub != nil {
		a.purposeWatch = nil
		sub.cancel()
	}
}

func (a *application) checkPurposeWatch() {
	sub := a.purposeWatch
	if sub == nil {
		return
	}
	if a.closing || a.page != "purpose" {
		a.stopPurposeWatch()
		a.purpose = purposeView{}
		return
	}
	if a.snapshot.Selected != sub.name || a.managed() != (sub.id != "") ||
		sub.id != "" && sub.id != a.backgroundID() || sub.owner != a.purpose.owner {
		a.stopPurposeWatch()
		a.purpose = purposeView{issue: "连接已变更，请刷新状态。"}
	}
}

func (a *application) watchPendingPurpose(profile updateEnrollment) {
	if !a.purpose.ready || a.purpose.state.Request == nil {
		return
	}
	ctx, cancel := context.WithCancel(a.ctx)
	sub := &purposeSubscription{cancel: cancel, name: a.snapshot.Selected, id: profile.id, owner: a.purpose.owner}
	a.purposeWatch = sub
	go func() {
		err := sub.watch(ctx, profile, func(state devicecatalog.PurposeState) {
			a.post(func() { a.purposeEvent(sub, state, nil) })
		})
		if ctx.Err() == nil {
			a.post(func() { a.purposeEvent(sub, devicecatalog.PurposeState{}, err) })
		}
	}()
}

func (sub *purposeSubscription) watch(ctx context.Context, profile updateEnrollment, apply func(devicecatalog.PurposeState)) error {
	if !profile.readable() {
		return client.ErrProfile
	}
	src, owner, err := client.DesktopPurposeSource(profile.dir, profile.name)
	if err != nil {
		return client.ErrProfile
	}
	defer src.Clear()
	if owner != sub.owner {
		return client.ErrProfile
	}
	return devicecatalog.WatchPurpose(ctx, src, apply)
}

// Only the window thread can accept a result. Events already posted by an
// old stream must never overwrite a refresh, a withdrawal or another request.
func (a *application) purposeEvent(sub *purposeSubscription, state devicecatalog.PurposeState, err error) {
	if a.purposeWatch != sub || a.closing || a.page != "purpose" || a.working {
		return
	}
	if err == nil && !state.Valid() {
		err = devicecatalog.ErrReply
	}
	if err != nil || state.Request == nil {
		a.stopPurposeWatch()
	}
	switch {
	case errors.Is(err, devicecatalog.ErrUnsupported):
		a.setNotice("当前服务端不支持自动更新，请点“刷新状态”。")
	case errors.Is(err, client.ErrProfile):
		a.purpose = purposeView{issue: "连接已变更，请刷新状态。"}
	case err != nil:
		a.purpose = purposeView{issue: purposeIssue(err, false)}
	default:
		a.purpose = purposeView{state: state, owner: sub.owner, ready: true}
	}
	a.render()
}

func (a *application) purposeAction(action int) {
	if a.working || a.closing || a.snapshot.Selected == "" {
		return
	}
	if action == idPurpose && a.page == "settings" {
		a.page, a.purpose = "purpose", purposeView{}
		a.setNotice("")
		action = idPurposeRead
	}
	if a.page != "purpose" || !a.purpose.allows(action) {
		return
	}
	a.stopPurposeWatch()
	if a.hidden {
		// Synthetic window tests never read credentials or contact a server.
		a.render()
		return
	}
	dir, name, managed := a.startup.data, a.snapshot.Selected, a.managed()
	id := ""
	if managed {
		id = a.backgroundID()
	}
	label := "正在读取用途…"
	switch action {
	case idPurposeHome, idPurposeOffice:
		label = "正在提交申请…"
	case idPurposeCancel:
		label = "正在撤回申请…"
	}
	view := a.purpose
	var profile updateEnrollment
	a.work(label, func() error {
		profile = selectedEnrollment(dir, name, id)
		if managed && (id == "" || profile.id != id) {
			view = purposeView{issue: "请使用最初添加连接的 Windows 账户和原连接目录重试。"}
			return nil
		}
		view = view.perform(a.ctx, profile, action)
		return nil
	}, func() {
		if a.page != "purpose" {
			return
		}
		if name != a.snapshot.Selected || managed != a.managed() || managed && a.backgroundID() != id {
			a.goHome()
			a.setNotice("连接已变更，请重新查看用途。")
			return
		}
		a.purpose = view
		a.watchPendingPurpose(profile)
		a.render()
		a.focus(idPurposeRead)
	})
}

//go:build windows

package desktopui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/client"
	"lazywolf/internal/clientserviceid"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/ota"
	"lazywolf/internal/otawindows"
	"lazywolf/internal/paths"
	"lazywolf/internal/version"
)

const (
	desktopBrand       = "懒狼 LazyWolf"
	desktopAttribution = desktopBrand + "  ·  作者 龙  ·  © 2026 龙"
)

func desktopVersionLabel() string { return "LazyWolf  v" + version.Version }

type updateState struct {
	channel                       updateChannel
	verifiedVersion               string
	confirmLocal, elevatedRead    bool
	status                        otawindows.Status
	release                       ota.Signed
	profile                       updateEnrollment
	failure, detail               string
	installing, done, trayPending bool
	downloading                   bool
	percent                       int32
}

// The update belongs to this executable, not to a selected profile. Keep
// displaying the running version until this window actually exits.
func (u *updateState) needsReopen() bool {
	return u.done && !u.status.Managed && !u.status.Pending && u.release.Signature != ""
}

func (a *application) downloadProgress(received, total int64) {
	if a.page != "update" || a.closing || !a.working || a.update.installing || total <= 0 || total > ota.MaxPayload {
		return
	}
	a.update.downloading = true
	a.update.percent = int32(min(total, max(0, received)) * 100 / total)
	a.workingText = fmt.Sprintf("下载中 %d%%", a.update.percent)
	setText(a.controls[idUpdateAction], a.workingText)
	invalidateRect.Call(a.hwnd, 0, 0)
}

func (a *application) updateBar() (track, fill rect) {
	track = rect{a.s(260), a.s(266), a.s(a.width - 36), a.s(274)}
	fill = track
	fill.right = fill.left + (track.right-track.left)*a.update.percent/100
	return track, fill
}

// navUpdateLabel is the stable sidebar entry; updateLabel is the primary action
// inside the update page.
func (a *application) navUpdateLabel() string {
	switch {
	case a.update.needsReopen():
		return "新版待启用"
	case a.update.failure != "":
		return "更新未完成"
	default:
		return "检查更新"
	}
}

func (a *application) updateLabel() string {
	switch {
	case a.page != "update":
		return "检查更新"
	case a.working:
		return a.workingText
	case a.update.needsReopen():
		return "重新打开"
	case a.update.done:
		return "已完成"
	case a.update.status.Pending:
		return "检查更新"
	case a.update.release.Signature != "":
		return "下载并安装"
	case a.update.confirmLocal:
		return "允许读取更新"
	case a.update.failure != "":
		return "重新检查"
	default:
		return "检查更新"
	}
}

func (a *application) updateHeadline() string {
	if a.update.failure != "" {
		return a.update.failure
	}
	if a.update.needsReopen() {
		return "已安装 " + a.update.release.Manifest.Version
	}
	if a.update.done {
		if a.update.status.Pending {
			return "上次更新已处理"
		}
		return "更新已完成"
	}
	if a.update.status.Pending {
		return "上次更新中断"
	}
	if m := a.update.release.Manifest; m.Version != "" {
		return fmt.Sprintf("%s  →  %s   ·   %.1f MB", version.Version, m.Version, float64(m.Size)/(1<<20))
	}
	return "当前版本 " + version.Version
}

func (a *application) updateDetail() string {
	if a.page == "update" && !a.working && !a.update.done && !a.update.status.Pending && a.update.failure == "" &&
		(a.update.channel != fromEnrollment || a.update.profile.name != "") {
		return "来源 · " + a.update.channel.label() + "　" + a.updateDescription()
	}
	return a.updateDescription()
}

func (a *application) updateDescription() string {
	if a.update.needsReopen() {
		if a.snapshot.Active != "" {
			return "当前连接仍在使用 " + version.Version + "。请先返回首页断开连接，再启用新版。"
		}
		return "当前运行 " + version.Version + "。重新打开懒狼后启用新版。"
	}
	if a.update.detail != "" {
		return a.update.detail
	}
	if a.update.status.Pending {
		if a.working {
			if a.update.status.Managed {
				return "请确认 Windows 提示，开机连接可能会短暂重连。"
			}
			return "正在核对安装状态，请稍候。"
		}
		return "重新打开懒狼时，会自动检查未完成的更新。"
	}
	if a.update.release.Signature != "" {
		if a.update.elevatedRead && !a.working {
			return "下载时需再次确认 Windows 提示。"
		}
		if a.update.status.Managed {
			return "请确认 Windows 提示，开机连接会短暂重连。"
		}
		if a.snapshot.Active != "" {
			return "更新会保留当前连接。下次打开懒狼时使用新版。"
		}
		return "安装后懒狼会自动重开，保留连接设置。"
	}
	return ""
}

type updateEnrollment struct{ dir, name, id string }

func updateFolders(primary string) []string {
	dirs := []string{primary}
	if local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0); err == nil {
		defaultDir := filepath.Join(local, paths.AppDirName)
		if !strings.EqualFold(primary, defaultDir) {
			dirs = append(dirs, defaultDir)
		}
	}
	if home, err := windows.KnownFolderPath(windows.FOLDERID_Profile, 0); err == nil {
		legacy := filepath.Join(home, "LazyWolfData")
		if !strings.EqualFold(primary, legacy) {
			dirs = append(dirs, legacy)
		}
	}
	return dirs
}

func updatePathOK(path string, dir bool) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil || !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 {
		return false
	}
	attr, err := windows.GetFileAttributes(p)
	return err == nil && attr&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 && (attr&windows.FILE_ATTRIBUTE_DIRECTORY != 0) == dir
}

// A tray launched at sign-in knows only the installation's opaque profile
// ID. Compare names in the current user's known roots before opening any
// profile or credential. A matching name alone cannot identify a connection.
func updateProfile(selected, id string, roots ...string) updateEnrollment {
	if id == "" {
		if len(roots) == 0 || selected == "" {
			return updateEnrollment{}
		}
		return updateEnrollment{dir: roots[0], name: selected}
	}
	for _, dir := range roots {
		if !updatePathOK(dir, true) || !updatePathOK(client.Root(dir), true) {
			continue
		}
		names, err := client.List(dir)
		if err != nil {
			continue
		}
		for _, name := range names {
			if clientserviceid.ID(dir, name) == id {
				return updateEnrollment{dir: dir, name: name, id: id}
			}
		}
	}
	return updateEnrollment{}
}

func selectedEnrollment(dir, name, id string) updateEnrollment {
	if id == "" {
		return updateProfile(name, id, dir)
	}
	return updateProfile(name, id, updateFolders(dir)...)
}

// Updates and purpose requests may use only the verified, original profile.
func (p updateEnrollment) readable() bool {
	if p.id != "" {
		dir, err := client.Dir(p.dir, p.name)
		if err != nil || clientserviceid.ID(p.dir, p.name) != p.id || !clientserviceid.Managed(p.dir, p.name) ||
			!updatePathOK(p.dir, true) || !updatePathOK(client.Root(p.dir), true) || !updatePathOK(dir, true) ||
			!updatePathOK(filepath.Join(dir, client.ProfileFile), false) || !updatePathOK(filepath.Join(dir, client.SecretsFile), false) {
			return false
		}
	}
	return p.name != "" && p.dir != ""
}

func (p updateEnrollment) source() (ota.Source, error) {
	if !p.readable() {
		return ota.Source{}, client.ErrProfile
	}
	return client.DesktopUpdateSource(p.dir, p.name)
}

func (a *application) checkUpdates() {
	dir, name, id, managed := a.startup.data, a.snapshot.Selected, a.startup.attached, a.managed()
	joined := a.hasUpdateEnrollment()
	approve, hwnd := a.page == "update" && a.update.confirmLocal, a.hwnd
	// Keep the last installation result when returning from another page. Only
	// an explicit check on this page may discard it and fetch a new offer.
	revisit := a.page != "update" && a.update.failure != ""
	a.page = "update"
	a.setNotice("")
	if a.update.needsReopen() || revisit {
		a.render()
		a.focusUpdate()
		return
	}
	a.update = updateState{}
	if a.hidden {
		// Layout fixtures exercise the real navigation but never query SCM,
		// read device credentials or contact an update server.
		if !joined {
			a.update.channel = fromOfficial
			a.update.detail = "已是最新版本。"
		}
		a.render()
		a.focus(idUpdateAction)
		return
	}
	var next updateState
	a.work("正在检查…", func() error {
		st, err := otawindows.Inspect(managed)
		readOnly := errors.Is(err, otawindows.ErrElevated)
		if err != nil && !readOnly {
			// A different window may already have updated this image. An
			// old process can no longer pass the version probe at that path.
			if !managed && next.findInstalledDesktop() {
				return nil
			}
			return err
		}
		next.status = st
		if st.Pending {
			return nil
		}
		defer func() {
			if readOnly && next.release.Signature != "" {
				next.detail = "发现新版 " + next.release.Manifest.Version + "。请用普通方式运行懒狼，或用新版安装包升级客户端。"
				next.release = ota.Signed{}
			}
			next.checkLocation(otawindows.CheckStandaloneLocation)
		}()
		if st.Managed {
			installed, e := clientsvc.UpdateProfile()
			if e != nil || !matchesInstalledProfile(dir, name, id, installed) {
				next.detail = "请从托盘打开懒狼，用原来的开机连接检查更新。"
				return nil
			}
			joined, id = true, installed
		}
		if !joined {
			next.channel = standaloneChannel(a.ctx, dir)
			if approve && next.channel != fromLocalHome {
				next.detail = "本机状态已变化，请重新检查。"
				return nil
			}
			next.checkStandalone(a.ctx, hwnd, approve)
			return nil
		}
		if managed && id == "" {
			id = clientserviceid.ID(dir, name)
		}
		next.profile = selectedEnrollment(dir, name, id)
		if next.profile.name == "" {
			next.detail = "请先在首页选择已有连接。"
			if id != "" {
				next.detail = "请用最初添加连接的 Windows 账户和原连接目录打开懒狼。"
			}
			return nil
		}
		next.checkEnrolled(a.ctx)
		return nil
	}, func() {
		if next.status.Pending {
			a.resolveInterrupted(next.status)
			return
		}
		a.update = next
		a.focusUpdate()
	})
}

// Inspect identifies the installed service image even when the user has
// selected a different, standalone connection in that window.
func (u *updateState) checkLocation(check func() error) {
	if u.status.Managed || u.release.Signature == "" {
		return
	}
	if err := check(); err != nil {
		u.release, u.detail = ota.Signed{}, err.Error()
	}
}

func (a *application) focusUpdate() {
	if a.update.needsReopen() && a.snapshot.Active != "" {
		a.focus(idBack)
	} else {
		a.focus(idUpdateAction)
	}
}

func (u *updateState) findInstalledDesktop() bool {
	exe, err := os.Executable()
	if err != nil || !updatePathOK(exe+".ota.json", false) {
		return false
	}
	release, image, err := otawindows.CommittedDesktop()
	if err != nil {
		return false
	}
	image.Close()
	*u = updateState{done: true, release: release}
	return true
}

func (u *updateState) offer(s ota.Signed, err error) {
	u.release, u.detail = ota.Signed{}, ""
	u.verifiedVersion = ""
	if err == nil && !s.Manifest.Rollback {
		u.verifiedVersion = s.Manifest.Version
	}
	switch {
	case errors.Is(err, ota.ErrNoUpdate):
		u.detail = "管理员还没有发布 Windows 更新。"
	case errors.Is(err, ota.ErrAuth):
		u.detail = "当前连接未获授权，请联系管理员。"
	case errors.Is(err, ota.ErrInvalid):
		u.detail = "无法验证此更新，已停止下载。"
	case err != nil:
		u.detail = "暂时无法连接更新服务，请稍后再试。"
	case s.Manifest.Rollback:
		u.detail = "此更新不适用于当前客户端。"
	case !ota.Newer(s, version.Version):
		u.detail = "已是最新版本。"
	default:
		u.release = s
	}
}

func (a *application) resumeInterruptedUpdate(managed bool) {
	if st, ok := otawindows.Interrupted(managed); ok {
		a.resolveInterrupted(st)
	}
}

// Only a locally verified, unfinished transaction can reach this path.
// There is no command to switch back after a completed update.
func (a *application) resolveInterrupted(st otawindows.Status) {
	if !st.Pending || a.hidden || a.working || a.closing {
		return
	}
	a.page = "update"
	a.update = updateState{status: st, installing: true}
	hwnd := a.hwnd
	a.workResult("正在处理…", func() error {
		return otawindows.RecoverInterrupted(hwnd, st, func() {
			a.post(a.managedUpdateStarted)
		})
	}, a.installResult)
}

// openUpdate is the sidebar entry. It only navigates and starts a check; the
// in-page action button handles install and reopen decisions.
func (a *application) openUpdate() {
	if a.working || a.closing || a.disconnecting || a.snapshot.Busy || a.page == "update" {
		return
	}
	a.checkUpdates()
}

func (a *application) updateAction() {
	if a.working || a.closing || a.disconnecting || a.snapshot.Busy || a.page != "update" {
		return
	}
	if a.update.done {
		if a.update.needsReopen() {
			a.reopenDesktop()
		}
		return
	}
	if a.update.status.Pending || a.update.release.Signature == "" {
		a.checkUpdates()
		return
	}
	if a.hidden {
		return
	}
	a.update.downloading, a.update.percent = false, 0
	u := a.update
	hwnd := a.hwnd
	dir, name, id, joined := a.startup.data, a.snapshot.Selected, a.startup.attached, a.hasUpdateEnrollment()
	var installed updateState
	a.workResult("正在准备…", func() error {
		// The offer may have been left open while another window updated.
		if !u.status.Managed && installed.findInstalledDesktop() {
			return nil
		}
		if !u.stillSelected(a.ctx, dir, name, id, joined) {
			return errors.New("更新来源已变化，请重新检查")
		}
		cache, err := otawindows.Cache()
		if err != nil {
			return errors.New("无法创建更新缓存，请检查磁盘空间和权限")
		}
		file, err := u.fetch(a.ctx, hwnd, cache, func(done, total int64) {
			a.post(func() { a.downloadProgress(done, total) })
		})
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return errors.New("已取消更新")
			}
			if errors.Is(err, ota.ErrAuth) || errors.Is(err, ota.ErrNoUpdate) {
				return errors.New("更新来源或发布状态已变化，请重新检查")
			}
			if errors.Is(err, ota.ErrInvalid) {
				return errors.New("更新包校验失败，已取消安装")
			}
			return errors.New("下载未完成，请稍后重试")
		}
		defer os.Remove(file)
		if !u.stillSelected(a.ctx, dir, name, id, joined) {
			return errors.New("更新来源已变化，请重新检查")
		}
		// Cancellation is safe through the download. Once consent and the
		// atomic switch begin, keep this UI alive until the result is known.
		ready := make(chan struct{})
		a.post(func() {
			if a.closing {
				return
			}
			a.beginUpdateInstall()
			close(ready)
		})
		select {
		case <-a.ctx.Done():
			return a.ctx.Err()
		case <-ready:
		}
		return otawindows.ApplyWithProgress(hwnd, u.status.Managed, u.release, file, func() {
			a.post(a.managedUpdateStarted)
		})
	}, func(err error) {
		if installed.needsReopen() {
			a.update = installed
			a.focusUpdate()
			return
		}
		a.installResult(err)
	})
}

func (a *application) beginUpdateInstall() {
	a.update.installing, a.update.downloading = true, false
	a.workingText = "正在安装…"
	if a.update.status.Managed {
		a.workingText = "等待确认…"
	}
	a.render()
}

// The elevated helper has started. Its exit code will tell us whether the
// installation and connection checks succeeded, not which step it is on.
func (a *application) managedUpdateStarted() {
	if a.closing || !a.working || a.page != "update" || !a.update.installing || !a.update.status.Managed {
		return
	}
	if a.update.status.Pending {
		a.workingText = "正在恢复…"
		a.update.detail = "正在检查并修复上次未完成的更新。"
	} else {
		a.workingText = "正在安装…"
		a.update.detail = "正在检查新版。之前已连接的电脑，重新连上后才会完成更新。"
	}
	a.render()
}

func (a *application) installResult(err error) {
	a.setNotice("")
	a.update.installing, a.update.downloading = false, false
	a.update.trayPending = errors.Is(err, otawindows.ErrTrayRefresh)
	if err == nil || a.update.trayPending {
		a.finishUpdate()
		return
	}
	// Keep only the user-facing result and interrupted-transaction state.
	// The downloaded file is gone and the original enrollment may change.
	result := updateState{status: a.update.status, failure: "更新未完成", detail: err.Error()}
	if otawindows.Restored(err) {
		result.failure = "已恢复原版本 " + version.Version
		result.detail = strings.TrimPrefix(result.detail, "已恢复原版本。")
	} else if target := a.update.release.Manifest.Version; target != "" {
		result.failure = "未能更新到 " + target
	}
	a.update = result
	a.focusUpdate()
}

func (a *application) finishUpdate() {
	a.update.done = true
	if a.update.needsReopen() {
		a.focusUpdate()
		a.reopenDesktop()
		return
	}
	a.update.detail = "重新打开懒狼后生效。"
	if a.update.trayPending {
		messageBox.Call(a.hwnd, uintptr(unsafe.Pointer(utf(otawindows.ErrTrayRefresh.Error()))), uintptr(unsafe.Pointer(utf("懒狼更新完成"))), 0x40)
	}
	if a.snapshot.Active != "" {
		a.update.detail = "已保留当前连接，重新打开懒狼后生效。"
		return
	}
	exe, err := os.Executable()
	args := []string{"-data", a.startup.data}
	if a.update.status.Managed {
		exe, err = clientsvc.UpdateImage()
		args = append(args, "-managed")
	}
	if err != nil {
		return
	}
	cmd := exec.Command(exe, args...)
	if a.startReplacement(cmd) == nil {
		postMessage.Call(a.hwnd, 0x10, 0, 0)
	}
}

// The replacement can run before the old UI thread processes WM_CLOSE.
// A normal launch activates us. A replacement must outlive us instead.
func (a *application) startReplacement(cmd *exec.Cmd) error {
	a.restarting.Store(true)
	if err := cmd.Start(); err != nil {
		a.restarting.Store(false)
		return err
	}
	_ = cmd.Process.Release()
	return nil
}

// Never disconnect an active tunnel to switch images. Only an idle window
// can restart. Pin and verify the installed file again immediately before
// launching, even if the user left this page open for a long time.
func (a *application) reopenDesktop() {
	if a.hidden || a.closing || a.working || a.disconnecting || a.snapshot.Busy || a.snapshot.Active != "" {
		return
	}
	data, want := a.startup.data, a.update.release
	a.update.installing = true
	a.work("正在重新打开…", func() error {
		defer a.post(func() { a.update.installing = false })
		release, image, err := otawindows.CommittedDesktop()
		if err != nil {
			return errors.New("暂时无法确认新版，请稍后重试。")
		}
		defer image.Close()
		if release != want {
			return errors.New("安装版本已变化，请关闭懒狼后重新打开。")
		}
		if s := a.controller.Snapshot(); s.Active != "" || s.Busy {
			return errors.New("请先断开当前连接。")
		}
		cmd := exec.Command(image.Name(), "-data", data)
		if a.startReplacement(cmd) != nil {
			return errors.New("未能打开新版，请稍后重试。")
		}
		return nil
	}, func() {
		// Enter the normal close path before a double-click can start a
		// second copy. WM_CLOSE handles controller shutdown asynchronously.
		sendMessage.Call(a.hwnd, 0x10, 0, 0)
	})
}

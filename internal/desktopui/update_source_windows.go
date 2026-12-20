//go:build windows

package desktopui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"lazywolf/internal/client"
	"lazywolf/internal/clientserviceid"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/hostsetup"
	"lazywolf/internal/localhostrole"
	"lazywolf/internal/localupdate"
	"lazywolf/internal/ota"
	"lazywolf/internal/rolemaintenance"
)

type updateChannel uint8

const (
	fromEnrollment updateChannel = iota
	fromLocalHome
	fromOfficial
)

func (a *application) hasUpdateEnrollment() bool {
	return a.snapshot.Selected != "" || a.snapshot.Active != "" || len(a.snapshot.Profiles) > 0 || a.startup.attached != "" || a.startup.name != ""
}

// Select by enrollment first, never by trying sources until one responds.
// An empty, unavailable or revoked feed still belongs to its administrator.
func chooseChannel(joined bool, hasHost func() bool) updateChannel {
	if joined {
		return fromEnrollment
	}
	if hasHost() {
		return fromLocalHome
	}
	return fromOfficial
}

func (c updateChannel) label() string {
	switch c {
	case fromLocalHome:
		return "本机家庭主机"
	case fromOfficial:
		return "懒狼官网"
	}
	return "当前网络"
}

// Recheck profile presence before leaving the private update channel.
// An unreadable profile directory must not be treated as first use.
func profilePresent(dir string) bool {
	if dir == "" {
		return true
	}
	root := client.Root(dir)
	if info, err := os.Lstat(root); err == nil && !info.IsDir() {
		return true
	}
	dirs, err := os.ReadDir(root)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	for _, d := range dirs {
		if d.Type()&os.ModeSymlink != 0 {
			return true
		}
		if !d.IsDir() || client.ValidName(d.Name()) != nil {
			continue
		}
		if _, err := os.Lstat(filepath.Join(root, d.Name(), client.ProfileFile)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// A background installation always belongs to its original network. A
// different account or -data directory can hide that network from the UI.
func matchesInstalledProfile(dir, name, attached, installed string) bool {
	if installed == "" {
		return false
	}
	if attached != "" {
		return attached == installed
	}
	return dir != "" && name != "" && clientserviceid.ID(dir, name) == installed
}

func standaloneChannel(ctx context.Context, dir string) updateChannel {
	return chooseChannel(profilePresent(dir), func() bool { return rolemaintenance.HasLocalHost(ctx) })
}

func (u *updateState) checkEnrolled(ctx context.Context) {
	src, err := u.profile.source()
	if err != nil {
		u.detail = "无法读取原连接，请使用最初添加连接的 Windows 账户重试。"
		return
	}
	defer src.Clear()
	u.offer(ota.Check(ctx, src, ota.Windows))
}

// CheckRelease is the noninteractive equivalent of the update page. Never
// install, request elevation, pick between networks or print profile data.
func CheckRelease(ctx context.Context, dir string) (string, bool) {
	profiles, err := client.List(dir)
	if err != nil || len(profiles) > 1 {
		return "network selection required", false
	}
	var state updateState
	exe, err := os.Executable()
	if err != nil || clientsvc.IsInstalledImage(exe) || clientsvc.InterruptedUpdateImage(exe) {
		id, e := clientsvc.UpdateProfile()
		if err != nil || e != nil || len(profiles) != 1 || !matchesInstalledProfile(dir, profiles[0], "", id) {
			return "enrolled unavailable", false
		}
		state.profile = selectedEnrollment(dir, profiles[0], id)
		state.checkEnrolled(ctx)
	} else if len(profiles) == 1 {
		state.profile = selectedEnrollment(dir, profiles[0], "")
		state.checkEnrolled(ctx)
	} else {
		state.channel = standaloneChannel(ctx, dir)
		state.checkStandalone(ctx, 0, false)
	}
	channel := map[updateChannel]string{fromEnrollment: "enrolled", fromLocalHome: "local", fromOfficial: "official"}[state.channel]
	if state.verifiedVersion == "" {
		return channel + " unavailable", false
	}
	return channel + " " + state.verifiedVersion, true
}

func (u *updateState) checkStandalone(ctx context.Context, hwnd uintptr, approve bool) {
	var s ota.Signed
	var err error
	switch u.channel {
	case fromLocalHome:
		s, err = localupdate.Check(ctx)
		if errors.Is(err, localupdate.ErrConfirm) {
			if !approve {
				u.confirmLocal = true
				u.detail = "本机更新受 Windows 保护。确认后只读取已发布的客户端更新。"
				return
			}
			u.elevatedRead = true
			s, _, err = localupdate.Elevated(ctx, hwnd, ota.Signed{}, "", nil)
		}
	case fromOfficial:
		if !hostsetup.CanDownload() {
			u.detail = "此版本未设置官网更新源。请使用原安装包来源更新。"
			return
		}
		s, err = hostsetup.CheckOfficial(ctx)
	default:
		u.detail = "请在首页选择已有连接，再检查更新。"
		return
	}
	u.offer(s, err)
	switch {
	case errors.Is(err, context.Canceled):
		u.detail = "已取消读取本机更新。"
	case errors.Is(err, localupdate.ErrHost):
		u.detail = "无法直接读取此家庭主机的更新。请用新版安装包升级客户端。"
		if localhostrole.Inspect(ctx) == localhostrole.Stopped {
			u.detail = "请先在「本机组件」启动家庭主机，再检查更新。"
		}
	case errors.Is(err, ota.ErrNoUpdate) && u.channel == fromOfficial:
		u.detail = "官网暂未提供 Windows 更新。"
	case err != nil && u.channel == fromLocalHome && !errors.Is(err, ota.ErrNoUpdate) && !errors.Is(err, ota.ErrInvalid):
		u.detail = "无法读取本机已发布的更新，请检查家庭主机。"
	}
}

func (u updateState) stillSelected(ctx context.Context, dir, name, id string, joined bool) bool {
	if u.channel == fromEnrollment {
		if u.status.Managed {
			installed, err := clientsvc.UpdateProfile()
			if err != nil || installed != u.profile.id || !matchesInstalledProfile(dir, name, id, installed) {
				return false
			}
		}
		if u.profile.id != "" {
			return u.profile.id == id || (id == "" && name == u.profile.name && strings.EqualFold(dir, u.profile.dir))
		}
		return id == "" && name == u.profile.name && strings.EqualFold(dir, u.profile.dir)
	}
	return !joined && standaloneChannel(ctx, dir) == u.channel
}

func (u updateState) fetch(ctx context.Context, hwnd uintptr, dir string, progress func(int64, int64)) (string, error) {
	switch u.channel {
	case fromLocalHome:
		if u.elevatedRead {
			_, path, err := localupdate.Elevated(ctx, hwnd, u.release, dir, progress)
			return path, err
		}
		return localupdate.Download(ctx, u.release, dir, progress)
	case fromOfficial:
		return hostsetup.DownloadOfficial(ctx, u.release, dir, progress)
	case fromEnrollment:
		src, err := u.profile.source()
		if err != nil {
			return "", ota.ErrAuth
		}
		defer src.Clear()
		return ota.Download(ctx, src, u.release, dir, progress)
	}
	return "", ota.ErrInvalid
}

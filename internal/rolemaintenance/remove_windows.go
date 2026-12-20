//go:build windows

package rolemaintenance

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"lazywolf/internal/winelevate"
	"lazywolf/internal/winlocal"
)

const helperFlag = "-remove-local-role"

const (
	removed = 8400 + iota
	changed
	busy
	stoppingFailed
	backupFailed
	uninstallFailed
	recoveryFailed
	verificationFailed
	unknownActivity
	configured
	panelOpen
)

var (
	backupID   = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{24}$`)
	digestID   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errChanged = errors.New("本机安装状态已变化，请重新检查。")
)

func (i Info) token() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%d", i.Role, i.Version, i.identity, i.pid))))
}

func (r Role) destination(id string) string {
	base := programFiles()
	if base == "" || !backupID.MatchString(id) || r.Label() == "" {
		return ""
	}
	return filepath.Join(base, "LazyWolf Backups", string(r)+"-"+id)
}

// Remove is called only after two explicit confirmations in the desktop UI.
// Neither a command, a file path nor a settings file crosses elevation.
func Remove(ctx context.Context, hwnd uintptr, intent Info) (string, error) {
	if !intent.CanRemove() || Inspect(ctx, intent.Role) != intent {
		return "", errChanged
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", errBackup
	}
	id := time.Now().Format("20060102-150405-") + fmt.Sprintf("%x", nonce)
	dest := intent.Role.destination(id)
	if dest == "" {
		return "", errBackup
	}
	exe, err := os.Executable()
	if err != nil {
		return "", errChanged
	}
	dir, err := winlocal.PinDirectory(filepath.Dir(exe))
	if err != nil {
		return "", errChanged
	}
	defer dir.Close()
	image, err := winlocal.OpenLocked(exe)
	if err != nil {
		return "", errChanged
	}
	defer image.Close()
	args := windows.ComposeCommandLine([]string{helperFlag, string(intent.Role), intent.token(), id})
	if ctx.Err() != nil {
		return "", errChanged
	}
	code, err := winelevate.Run(hwnd, exe, args, nil)
	if errors.Is(err, context.Canceled) {
		return "", errors.New("已取消，未卸载。")
	}
	if err != nil {
		return "", err
	}
	switch code {
	case removed:
		return dest, nil
	case changed:
		return "", errChanged
	case busy:
		return "", errors.New("本机服务可能仍有连接。请先关闭管理页，等连接断开后重试。")
	case configured:
		return "", errors.New("家庭主机还有已启用的设备。请先确认无人使用，再由管理员停止本机家庭主机服务后重试。")
	case unknownActivity:
		return "", errors.New("无法确定设备使用情况，未卸载。请让管理员检查本机服务。")
	case panelOpen:
		return "", errors.New("请先关闭本机的中继管理窗口再重试。")
	case stoppingFailed:
		return "", fmt.Errorf("未能确认%s已停止，请检查服务状态。", intent.Role.Label())
	case backupFailed:
		return "", errBackup
	case uninstallFailed:
		return dest, errors.New("卸载未完成，备份已保留。请关闭管理窗口后重试。")
	case recoveryFailed:
		return "", errors.New("卸载中断，未能恢复运行。请检查本机服务。")
	case verificationFailed:
		return dest, errors.New("已备份，卸载结果未能核实。请检查本机安装状态。")
	}
	return "", errors.New("未能确认卸载结果，请重新检查。")
}

func validArgs(args []string) bool {
	return len(args) == 4 && args[0] == helperFlag && Role(args[1]).Label() != "" && digestID.MatchString(args[2]) && backupID.MatchString(args[3])
}

// HandleHelper runs before any normal desktop or service startup. Exit code
// zero (e.g. an older executable) is never accepted as a successful removal.
func HandleHelper(args []string) (int, bool) {
	if len(args) == 0 || args[0] != helperFlag {
		return 0, false
	}
	if !validArgs(args) || !windows.GetCurrentProcessToken().IsElevated() {
		return changed, true
	}
	lock, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr(`Global\LazyWolfRoleSetup`))
	if lock != 0 {
		defer windows.CloseHandle(lock)
	}
	if err != nil || lock == 0 {
		return changed, true
	}
	i := Inspect(context.Background(), Role(args[1]))
	if !i.CanRemove() || i.token() != args[2] {
		return changed, true
	}
	return i.remove(args[3]), true
}

// Hold both the service and process through STOP. Never pass a caller's
// service name, stop a recycled process or hold SCM open across uninstall.
func (i Info) stop(dir string) int {
	s, err := i.Role.spec().open(windows.SERVICE_STOP)
	if err != nil {
		return changed
	}
	defer s.Close()
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, i.pid)
	if err != nil {
		return changed
	}
	defer windows.CloseHandle(p)
	name := make([]uint16, 32768)
	n := uint32(len(name))
	if windows.QueryFullProcessImageName(p, 0, &name[0], &n) != nil ||
		!strings.EqualFold(windows.UTF16ToString(name[:n]), filepath.Join(dir, i.Role.spec().program)) {
		return changed
	}
	if Inspect(context.Background(), i.Role) != i {
		return changed
	}
	if reason := i.blocker(filepath.Join(dir, "DATA")); reason != 0 {
		return reason
	}
	if _, err = s.Control(svc.Stop); err != nil {
		return stoppingFailed
	}
	exit, err := windows.WaitForSingleObject(p, 30000)
	if err != nil || exit != windows.WAIT_OBJECT_0 {
		return stoppingFailed
	}
	return 0
}

func (i Info) restore() bool {
	s, err := i.Role.spec().open(windows.SERVICE_START)
	if err != nil {
		return false
	}
	defer s.Close()
	if Inspect(context.Background(), i.Role) != i {
		return false
	}
	return s.Start() == nil
}

func runUninstaller(dir string) bool {
	// Never execute UninstallString. It is compared with this fixed path
	// during inspection; all switches and the working directory are fixed.
	cmd := exec.Command(filepath.Join(dir, "unins000.exe"), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

func (i Info) remove(id string) int {
	base, dest := programFiles(), i.Role.destination(id)
	if base == "" || dest == "" {
		return changed
	}
	dir := filepath.Join(base, i.Role.spec().service)
	data := filepath.Join(dir, "DATA")
	if !protected(data) {
		return backupFailed
	}
	if reason := i.blocker(data); reason != 0 {
		return reason
	}
	stage := dest + ".partial"
	if !prepareBackup(stage) {
		return backupFailed
	}
	defer os.Remove(stage) // Only if this attempt left an empty directory.
	stopped := i
	stopped.Running, stopped.pid = false, 0
	var files snapshot
	return (removal{
		stop:    func() int { return i.stop(dir) },
		restore: stopped.restore,
		same:    func() bool { return Inspect(context.Background(), i.Role) == stopped && protected(data) },
		backup: func() bool {
			var err error
			files, err = saveBackup(i, data, stage, privateDir)
			return err == nil && os.Rename(stage, dest) == nil && protected(dest)
		},
		intact:    func() bool { return files.matches(data) && files.matches(filepath.Join(dest, "DATA")) },
		uninstall: func() bool { return runUninstaller(dir) },
		gone: func() bool {
			if Inspect(context.Background(), i.Role) != (Info{Role: i.Role}) || !protected(data) {
				return false
			}
			_, err := os.Lstat(filepath.Join(dir, i.Role.spec().program))
			return errors.Is(err, os.ErrNotExist)
		},
	}).run(i.Running)
}

type removal struct {
	stop                                           func() int
	restore, same, backup, intact, uninstall, gone func() bool
}

func (ops removal) run(running bool) (code int) {
	if running {
		if result := ops.stop(); result != 0 {
			return result
		}
		defer func() {
			if code != removed && code != verificationFailed && !ops.restore() {
				code = recoveryFailed
			}
		}()
	}
	if !ops.same() {
		return changed
	}
	if !ops.backup() || !ops.intact() {
		return backupFailed
	}
	if !ops.same() {
		return changed
	}
	if !ops.uninstall() {
		return uninstallFailed
	}
	if !ops.gone() || !ops.intact() {
		return verificationFailed
	}
	return removed
}

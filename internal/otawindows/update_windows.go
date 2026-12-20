//go:build windows

package otawindows

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/clienttray"
	"lazywolf/internal/lock"
	"lazywolf/internal/ota"
	"lazywolf/internal/version"
)

type Status struct {
	Managed, Pending bool
}

var ErrTrayRefresh = errors.New("更新已完成，重新登录 Windows 后托盘将刷新")
var ErrElevated = errors.New("当前以管理员身份运行。请用普通方式打开，或关闭懒狼后用新版安装包升级。")
var errBaseline = errors.New("请从托盘打开主窗口更新。旧版需先安装支持更新的桌面版")

const helperResult = 7610

func Cache() (string, error) { return cacheDir(true) }

func target(managed bool) (install, error) {
	exe, err := os.Executable()
	if err != nil || !localPath(exe) {
		return install{}, errInvalid
	}
	managed = managed || clientsvc.IsInstalledImage(exe) || clientsvc.InterruptedUpdateImage(exe)
	if managed {
		exe, err = clientsvc.UpdateImage()
		if err != nil {
			return install{}, errInvalid
		}
	} else if windows.GetCurrentProcessToken().IsElevated() {
		return install{}, ErrElevated
	}
	i := install{exe: exe, managed: managed, current: version.Version, probe: probe,
		verify: func(f *os.File, s ota.Signed) error { return ota.VerifyFile(f, s, ota.Windows) },
		stop:   func(record) error { return nil }, resume: func(record, string) error { return nil }}
	if managed {
		i.stop, i.resume = stopService, resumeService
	}
	return i, nil
}

func Inspect(managed bool) (Status, error) {
	i, err := target(managed)
	if err != nil {
		return Status{}, err
	}
	return i.status(false)
}

// CheckStandaloneLocation runs only when a standalone update is offered.
// It never changes permissions, elevates or modifies the installed image.
func CheckStandaloneLocation() error {
	i, err := target(false)
	if err != nil || i.managed {
		return errLocation
	}
	return checkReplaceAccess(i.exe)
}

// CommittedDesktop pins a newer, fully verified standalone image while the
// old process is still serving its connection. The caller closes the file
// after starting the new image. Never treat a pending switch as a restart.
func CommittedDesktop() (ota.Signed, *os.File, error) {
	i, err := target(false)
	if err != nil {
		return ota.Signed{}, nil, errInvalid
	}
	return i.committedDesktop()
}

func (i install) committedDesktop() (ota.Signed, *os.File, error) {
	if i.managed {
		return ota.Signed{}, nil, errInvalid
	}
	if held, err := lock.Held(i.exe + ".ota.lock"); err != nil || held {
		return ota.Signed{}, nil, errBusy
	}
	r, err := i.read()
	if err != nil || r.Pending || r.Undo || r.Before != nil || !ota.Newer(r.Current, i.current) {
		return ota.Signed{}, nil, errInvalid
	}
	f, err := openLocal(i.exe)
	if err != nil {
		return ota.Signed{}, nil, errInvalid
	}
	if ota.VerifyFile(f, r.Current, ota.Windows) != nil {
		f.Close()
		return ota.Signed{}, nil, errInvalid
	}
	if held, err := lock.Held(i.exe + ".ota.lock"); err != nil || held {
		f.Close()
		return ota.Signed{}, nil, errBusy
	}
	return r.Current, f, nil
}

// Interrupted is a desktop startup check only. Service, tray and version
// probes can be running inside another updater's live transaction.
func Interrupted(managed bool) (Status, bool) {
	i, err := target(managed)
	if err != nil {
		return Status{}, false
	}
	st, err := i.status(true)
	return st, err == nil && st.Pending
}

func (i install) status(pendingOnly bool) (Status, error) {
	// Do not pin the current journal while an installer is replacing it.
	if held, err := lock.Held(i.exe + ".ota.lock"); err != nil {
		return Status{}, errLocation
	} else if held {
		return Status{}, errBusy
	}
	r, err := i.read()
	if err != nil {
		return Status{}, errInvalid
	}
	st := Status{Managed: i.managed, Pending: r.Pending}
	if pendingOnly && !st.Pending {
		return st, nil
	}
	if st.Pending {
		// This is only a hint for the UI. run takes the exclusive lock
		// and reads the journal again before changing anything.
		if !i.canReplay(r) {
			return Status{}, errRecovery
		}
	}
	if i.probe(i.exe, i.current) != nil {
		if !i.managed {
			return Status{}, errors.New("当前程序已变更，请关闭懒狼后重新打开")
		}
		return Status{}, errBaseline
	}
	return st, nil
}

type request struct {
	Action, Leaf string
	Release      ota.Signed
}

// Only the basename returned by ota.Download can cross the UAC boundary.
// No origin, credential, command or arbitrary source/destination path.
func (r request) valid() bool {
	switch r.Action {
	case "install":
		num, ok := strings.CutPrefix(r.Leaf, "lazywolf-")
		num, part := strings.CutSuffix(num, ".part")
		return ok && part && len(num) > 0 && len(num) <= 10 && strings.Trim(num, "0123456789") == "" &&
			ota.Verify(r.Release, ota.Windows) == nil && ota.Newer(r.Release, version.Version)
	case "recover":
		return r.Release == (ota.Signed{}) && r.Leaf == ""
	}
	return false
}

func execute(i install, r request) error {
	if !r.valid() {
		return errInvalid
	}
	path := ""
	if r.Action == "install" {
		dir, err := cacheDir(false)
		if err != nil {
			return errInvalid
		}
		path = filepath.Join(dir, r.Leaf)
	}
	return i.run(r.Release, path, r.Action)
}

type recoveryNotice string

func (n recoveryNotice) Error() string { return "已恢复原版本。" + string(n) }
func (n recoveryNotice) Unwrap() error { return errRestored }

// ErrResumeTimeout means the old image and its connection state were restored
// successfully. A failed rollback must never produce a success notice.
const ErrResumeTimeout = recoveryNotice("未能及时确认新版已连接，请检查网络后重试。")

func Restored(err error) bool { return errors.Is(err, errRestored) }

// Append only: the elevated helper and the desktop exchange these codes.
var exits = []error{
	nil, errors.New("未能更新，请关闭其他懒狼窗口后重试"), errBusy, errInvalid, errRestored, errRecovery,
	errLocation, errInUse, errSpace,
	recoveryNotice("无法在此位置替换，请用当前账户运行新版安装包。"),
	recoveryNotice("文件正被占用，请关闭其他懒狼窗口后重试。"),
	recoveryNotice("请清理磁盘空间后重试。"),
	ErrResumeTimeout,
}

func resultCode(err error) uint32 {
	if err == nil {
		return 0
	}
	var failure *restoredFailure
	if errors.As(err, &failure) && failure.step != "stop" && failure.step != "resume" {
		switch fileFailure(failure.code) {
		case errLocation:
			return 9
		case errInUse:
			return 10
		case errSpace:
			return 11
		}
	}
	// Specific recovery notices also match the generic restored error.
	for n := len(exits) - 1; n >= 2; n-- {
		if errors.Is(err, exits[n]) {
			return uint32(n)
		}
	}
	switch fileFailure(err) {
	case errLocation:
		return 6
	case errInUse:
		return 7
	case errSpace:
		return 8
	}
	return 1
}

// Helper accepts only a protected installed image running under the original
// Windows account. It does not trust any validation by the unelevated UI.
func Helper(args []string) int {
	if len(args) != 2 || len(args[1]) > 4096 || !windows.GetCurrentProcessToken().IsElevated() || clientsvc.CheckOwner(args[0]) != nil {
		return 1
	}
	exe, err := os.Executable()
	if err != nil || !(clientsvc.IsInstalledImage(exe) || clientsvc.InterruptedUpdateImage(exe)) {
		return 1
	}
	var r request
	raw, err := base64.RawURLEncoding.Strict().DecodeString(args[1])
	if err != nil || json.Unmarshal(raw, &r) != nil || !r.valid() {
		return 1
	}
	i, err := target(true)
	if err != nil {
		return 1
	}
	return helperResult + int(resultCode(execute(i, r)))
}

func Apply(hwnd uintptr, managed bool, release ota.Signed, file string) error {
	return ApplyWithProgress(hwnd, managed, release, file, nil)
}

// ApplyWithProgress signals once the elevated updater actually starts.
// The notification carries no credentials and does not imply readiness.
func ApplyWithProgress(hwnd uintptr, managed bool, release ota.Signed, file string, started func()) error {
	dir, err := cacheDir(false)
	if err != nil || !strings.EqualFold(filepath.Dir(file), dir) {
		return errInvalid
	}
	return submit(hwnd, managed, request{Action: "install", Leaf: filepath.Base(file), Release: release}, started)
}

// RecoverInterrupted cannot select a version or revert a committed update.
func RecoverInterrupted(hwnd uintptr, st Status, started func()) error {
	if !st.Pending {
		return errInvalid
	}
	return submit(hwnd, st.Managed, request{Action: "recover"}, started)
}

func submit(hwnd uintptr, managed bool, r request, started func()) error {
	i, err := target(managed)
	if err != nil || !r.valid() || i.managed != managed {
		return errInvalid
	}
	if !managed {
		return exits[resultCode(execute(i, r))]
	}
	data, err := json.Marshal(r)
	if err != nil {
		return errInvalid
	}
	code, err := clientsvc.ElevateUpdate(hwnd, base64.RawURLEncoding.EncodeToString(data), started)
	if errors.Is(err, context.Canceled) {
		return errors.New("已取消更新")
	}
	if err != nil {
		return err
	}
	if code == 2 {
		return errBaseline
	}
	if code < helperResult || code-helperResult >= uint32(len(exits)) {
		return exits[1]
	}
	code -= helperResult
	if code != 0 {
		return exits[code]
	}
	// The tray belongs to this desktop, not to the administrator token.
	found, closed := clienttray.CloseForUpdate()
	if found && (!closed || clientsvc.Tray(false) != nil) {
		return ErrTrayRefresh
	}
	return nil
}

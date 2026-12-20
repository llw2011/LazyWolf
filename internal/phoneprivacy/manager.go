package phoneprivacy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lazywolf/internal/lock"
	"lazywolf/internal/paths"
)

type prepared struct {
	public      Plan
	snapshot    Snapshot
	before      Package
	identity    IdentityProof
	restore     *Record
	historyHead string
}
type Manager struct {
	runner          Runner
	stateDir        string
	mu, operationMu sync.Mutex
	plans           map[string]prepared
	removeFile      func(string) error
	publishRecord   func(string, string) error
}

func New(adbPath, stateDir string) (*Manager, error) {
	p, err := validateADB(adbPath)
	if err != nil {
		return nil, err
	}
	return newManager(adbRunner{path: p}, stateDir)
}
func newManager(runner Runner, stateDir string) (*Manager, error) {
	if runner == nil || !filepath.IsAbs(stateDir) {
		return nil, errors.New("手机管理记录目录无效")
	}
	stateDir = filepath.Clean(stateDir)
	if err := noLinks(stateDir); err != nil {
		return nil, err
	}
	if err := paths.Ensure(stateDir); err != nil {
		return nil, errors.New("无法创建受保护的手机操作记录目录")
	}
	return &Manager{runner: runner, stateDir: stateDir, plans: map[string]prepared{}, removeFile: os.Remove, publishRecord: os.Link}, nil
}
func noLinks(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		if f, e := os.Lstat(p); e == nil {
			if f.Mode()&os.ModeSymlink != 0 {
				return errors.New("操作记录路径不能包含链接")
			}
		} else if !os.IsNotExist(e) {
			return errors.New("无法检查操作记录路径")
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return nil
}
func nonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func samePackage(a, b Package) bool {
	return a.Name == b.Name && a.UID == b.UID && a.Version == b.Version && a.VersionName == b.VersionName && a.CodePath == b.CodePath && a.System == b.System && a.LastUpdateTime == b.LastUpdateTime && a.FirstInstallTime == b.FirstInstallTime && reflect.DeepEqual(a.SharedPackages, b.SharedPackages)
}
func sameState(a, b Package) bool {
	return samePackage(a, b) && a.Installed == b.Installed && a.EnabledState == b.EnabledState
}

// Android can reset the user's firstInstallTime when removing a factory app
// and assign a new time when installing that same factory APK for the user.
func sameOperationPackage(a, b Package, factoryReinstall bool) bool {
	if factoryReinstall && a.hasRestorableSystemAPK() && b.hasRestorableSystemAPK() {
		a.FirstInstallTime = b.FirstInstallTime
	}
	return samePackage(a, b)
}

func restorable(r Record, p Package, fingerprint string) bool {
	if isRestoreAction(r.Action) || r.Fingerprint != fingerprint || !sameOperationPackage(r.Before, p, r.Action == Uninstall && r.Before.Installed && !p.Installed) {
		return false
	}
	if r.Status == "succeeded" {
		if r.After == nil || !sameState(*r.After, p) {
			return false
		}
	} else if r.Status != "pending" && r.Status != "uncertain" {
		return false
	}
	return r.Action == Disable && p.Installed && p.EnabledState == 3 || r.Action == Uninstall && !p.Installed && p.hasRestorableSystemAPK()
}
func latestRecords(records []Record) map[string]Record {
	latest := map[string]Record{}
	for _, r := range records {
		latest[r.Package] = r
	}
	return latest
}

func isRestoreAction(action Action) bool {
	return action == RestoreAction || action == ReviewRestoreAction
}

// A restore is a transaction, not an operation that consumes recovery as soon
// as its intent is written. Interrupted attempts remain attached to the original
// mutation. Only exact recorded pre-step/checkpoint/desired states can resume.
func restoreSource(records []Record, p Package, fingerprint string) (Record, bool) {
	head, ok := latestRecords(records)[p.Name]
	if !ok {
		return Record{}, false
	}
	if !isRestoreAction(head.Action) {
		return head, restorable(head, p, fingerprint)
	}
	original, found := recoveryOriginal(records, p, fingerprint)
	if !found {
		return Record{}, false
	}
	if sameState(p, original.Before) || original.Action == Uninstall && !head.Before.Installed && p.Installed && p.EnabledState == original.Before.EnabledState && (head.After == nil || samePackage(p, *head.After)) {
		return original, true
	} // already restored; record completion only
	if sameState(p, head.Before) {
		return original, true
	} // command had not completed
	if head.After != nil && sameState(p, *head.After) {
		return original, true
	} // verified partial step
	return Record{}, false
}

func recoveryOriginal(records []Record, p Package, fingerprint string) (Record, bool) {
	head, ok := latestRecords(records)[p.Name]
	if !ok || !isRestoreAction(head.Action) || head.Status == "succeeded" || head.Fingerprint != fingerprint {
		return Record{}, false
	}
	for _, original := range records {
		if original.ID != head.Restores {
			continue
		}
		if isRestoreAction(original.Action) || original.Serial != head.Serial || original.User != head.User || original.Package != head.Package || original.Fingerprint != head.Fingerprint || !reflect.DeepEqual(original.Identity, head.Identity) || !sameOperationPackage(original.Before, p, original.Action == Uninstall) {
			return Record{}, false
		}
		return original, true
	}
	return Record{}, false
}

func (m *Manager) Records(serial string, user int) ([]Record, error) {
	if !serialName.MatchString(serial) || user < 0 {
		return nil, errors.New("无效的设备身份")
	}
	if err := noLinks(m.stateDir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(m.stateDir)
	if err != nil {
		return nil, err
	}
	byID := map[string]Record{}
	priorities := map[string]int{}
	for _, entry := range entries {
		isResult := strings.HasSuffix(entry.Name(), ".result.json")
		isStep := strings.HasSuffix(entry.Name(), ".step.json")
		if !isResult && !isStep && !strings.HasSuffix(entry.Name(), ".intent.json") {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
			return nil, errors.New("操作记录格式异常")
		}
		path := filepath.Join(m.stateDir, entry.Name())
		f, err := os.Stat(path)
		if err != nil || f.Size() > 2<<20 {
			return nil, errors.New("操作记录无法核对")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var r Record
		if err := json.Unmarshal(b, &r); err != nil || r.ID == "" || r.Package == "" {
			return nil, errors.New("操作记录已损坏")
		}
		if _, err := time.Parse(time.RFC3339Nano, r.Time); err != nil {
			return nil, errors.New("操作记录时间无效")
		}
		if r.Serial == serial && r.User == user {
			priority := 1
			if isStep {
				priority = 2
			}
			if isResult {
				priority = 3
			}
			if _, exists := byID[r.ID]; !exists || priority > priorities[r.ID] {
				byID[r.ID] = r
				priorities[r.ID] = priority
			}
		}
	}
	var records []Record
	for _, r := range byID {
		records = append(records, r)
	}
	sort.Slice(records, func(i, j int) bool {
		a, _ := time.Parse(time.RFC3339Nano, records[i].Time)
		b, _ := time.Parse(time.RFC3339Nano, records[j].Time)
		if a.Equal(b) {
			return records[i].ID < records[j].ID
		}
		return a.Before(b)
	})
	return records, nil
}

func (m *Manager) Plan(ctx context.Context, old Snapshot, name string, action Action) (Plan, error) {
	if !packageName.MatchString(name) {
		return Plan{}, errors.New("包名格式无效")
	}
	if action != Disable && action != Uninstall && !isRestoreAction(action) {
		return Plan{}, errors.New("不支持的手机操作")
	}
	previous, ok := findPackage(old, name)
	if !ok {
		return Plan{}, errors.New("请先扫描并选择应用")
	}
	fresh, err := m.Scan(ctx, old.Serial)
	if err != nil {
		return Plan{}, err
	}
	current, ok := findPackage(fresh, name)
	if !ok || fresh.User != old.User || fresh.Fingerprint != old.Fingerprint || !sameState(previous, current) {
		return Plan{}, errors.New("设备用户或应用状态已改变，请重新扫描")
	}
	if current.ProtectedReason != "" {
		return Plan{}, errors.New(current.ProtectedReason)
	}
	if action == Uninstall && (previous.HasComponentOverrides || current.HasComponentOverrides) {
		return Plan{}, errors.New("此用户为应用设置了单独的组件状态，卸载后无法还原。请改用停用")
	}
	allowed := action == Disable && current.CanDisable || action == Uninstall && current.CanUninstall || action == RestoreAction && current.CanRestore || action == ReviewRestoreAction && current.NeedsRecoveryReview
	if !allowed {
		return Plan{}, errors.New("此应用当前不能执行该操作；普通用户应用未备份时不能卸载")
	}
	proof, apkPaths, err := m.identity(ctx, fresh.Serial, fresh.User, current)
	if err != nil {
		return Plan{}, err
	}
	checked, checkErr := m.Scan(ctx, fresh.Serial)
	checkedPackage, stillPresent := findPackage(checked, name)
	if checkErr != nil || checked.User != fresh.User || checked.Fingerprint != fresh.Fingerprint || !stillPresent || !sameState(current, checkedPackage) || checkedPackage.ProtectedReason != "" {
		return Plan{}, errors.New("读取 APK 期间应用或保护状态已变化，请重新扫描")
	}
	current.APKPaths = apkPaths
	id, err := nonce()
	if err != nil {
		return Plan{}, err
	}
	p := prepared{snapshot: fresh, before: current, identity: proof}
	history, historyErr := m.Records(fresh.Serial, fresh.User)
	if historyErr != nil {
		return Plan{}, historyErr
	}
	p.historyHead = latestRecords(history)[name].ID
	p.public = Plan{ID: id, Serial: fresh.Serial, Package: name, User: fresh.User, Action: action}
	switch action {
	case Disable:
		p.public.Summary = fmt.Sprintf("停用 %s（手机用户 %d）？\n应用将不能启动或在后台运行。应用数据保留，可从此页恢复原启用状态。", name, fresh.User)
	case Uninstall:
		if !checkedPackage.CanUninstall {
			return Plan{}, errors.New("应用恢复条件已改变，请重新扫描")
		}
		if err := m.installExistingSupported(ctx, fresh.Serial, fresh.User); err != nil {
			return Plan{}, err
		}
		p.public.Summary = fmt.Sprintf("从手机用户 %d 卸载 %s？\n之后可重新安装应用并恢复原启用状态。即使请求保留数据，Android 仍可能清除应用数据、重置权限和启动状态。要保留这些设置，请取消并选择停用。", fresh.User, name)
	case RestoreAction, ReviewRestoreAction:
		records, e := m.Records(fresh.Serial, fresh.User)
		if e != nil {
			return Plan{}, e
		}
		r, ok := restoreSource(records, current, fresh.Fingerprint)
		if action == ReviewRestoreAction {
			r, ok = recoveryOriginal(records, current, fresh.Fingerprint)
		}
		if !ok || !reflect.DeepEqual(r.Identity, proof) {
			return Plan{}, errors.New("原操作记录或 APK 身份不匹配，不能自动恢复")
		}
		if !current.Installed && r.Before.Installed {
			if !checkedPackage.hasRestorableSystemAPK() {
				return Plan{}, errors.New("该应用已卸载且没有可靠的预装 APK 恢复路径")
			}
			if err := m.installExistingSupported(ctx, fresh.Serial, fresh.User); err != nil {
				return Plan{}, err
			}
		}
		p.restore = &r
		p.public.Summary = fmt.Sprintf("恢复 %s（手机用户 %d）？\n只恢复懒狼记录的安装和启用状态，不覆盖应用数据。", name, fresh.User)
		if action == ReviewRestoreAction {
			p.public.Summary = fmt.Sprintf("核对恢复 %s（手机用户 %d，UID %d）？\n上次恢复中断，当前状态无法归属：%s。\n原记录目标：%s。\n此次会明确将当前状态改为该目标，可能覆盖之后的手动启用/停用选择；不会恢复或覆盖应用数据。仅在你确认需要时继续。", name, fresh.User, current.UID, describeState(current), describeState(r.Before))
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.plans) >= 32 {
		m.plans = map[string]prepared{}
	}
	m.plans[id] = p
	return p.public, nil
}

func (m *Manager) installExistingSupported(ctx context.Context, serial string, user int) error {
	unconfirmed := errors.New("设备未确认支持按用户恢复预装应用，本次操作已停止")
	out, err := m.shell(ctx, serial, "cmd", "package", "help")
	if rejectedOutput(out) || err != nil && !errors.Is(err, adbExitStatus(255)) {
		return unconfirmed
	}
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 4 && fields[0] == "install-existing" && fields[1] == "[--user" && fields[len(fields)-1] == "PACKAGE" {
				return nil
			}
		}
	}
	// Some Android builds implement install-existing but omit it from help.
	// Supplying only --user exercises its parser without providing a package
	// to install. AOSP returns 1 before invoking the package manager.
	out, err = m.shell(ctx, serial, "cmd", "package", "install-existing", "--user", strconv.Itoa(user))
	if errors.Is(err, adbExitStatus(1)) && strings.TrimSpace(out) == "Error: package name not specified" {
		return nil
	}
	return unconfirmed
}

func (m *Manager) writeRecord(r Record, suffix string) error {
	if err := noLinks(m.stateDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(m.stateDir, ".record-*.tmp")
	if err != nil {
		return errors.New("无法保存操作记录，未继续处置")
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return errors.New("无法保护操作记录")
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return errors.New("操作记录未完整保存")
	}
	// Link publishes complete synced bytes atomically and refuses replacement of
	// any existing record. A filesystem without hard-link support fails closed.
	if err := m.publishRecord(temporary, filepath.Join(m.stateDir, r.ID+suffix)); err != nil {
		return errors.New("无法原子保存操作记录，未继续处置")
	}
	return nil
}

func (m *Manager) Apply(ctx context.Context, plan Plan) (Record, error) {
	m.operationMu.Lock()
	defer m.operationMu.Unlock()
	lockPath := filepath.Join(m.stateDir, "phone-operation.lock")
	if err := noLinks(lockPath); err != nil {
		return Record{}, err
	}
	held, lockErr := lock.Acquire(lockPath)
	if lockErr != nil {
		return Record{}, errors.New("另一个手机操作正在进行，请等待后重新扫描")
	}
	defer held.Release()
	m.mu.Lock()
	p, ok := m.plans[plan.ID]
	delete(m.plans, plan.ID)
	m.mu.Unlock()
	if !ok || p.public != plan {
		return Record{}, errors.New("操作确认已失效，请重新扫描")
	}
	fresh, err := m.Scan(ctx, p.public.Serial)
	if err != nil {
		return Record{}, err
	}
	current, ok := findPackage(fresh, p.public.Package)
	if !ok || fresh.User != p.snapshot.User || fresh.Fingerprint != p.snapshot.Fingerprint || !sameState(current, p.before) || current.ProtectedReason != "" {
		return Record{}, errors.New("确认后设备或应用发生变化，未执行操作")
	}
	proof, _, err := m.identity(ctx, fresh.Serial, fresh.User, current)
	if err != nil {
		return Record{}, err
	}
	if !reflect.DeepEqual(proof, p.identity) {
		return Record{}, errors.New("APK 或签名发生变化，未执行操作")
	}
	checked, checkErr := m.Scan(ctx, fresh.Serial)
	checkedPackage, stillPresent := findPackage(checked, current.Name)
	if checkErr != nil || checked.User != fresh.User || checked.Fingerprint != fresh.Fingerprint || !stillPresent || !sameState(current, checkedPackage) || checkedPackage.ProtectedReason != "" {
		return Record{}, errors.New("读取 APK 期间应用或保护状态已变化，未执行操作")
	}
	history, historyErr := m.Records(fresh.Serial, fresh.User)
	if historyErr != nil || latestRecords(history)[current.Name].ID != p.historyHead {
		return Record{}, errors.New("确认后操作记录已改变，请重新确认")
	}
	if p.public.Action == Uninstall || isRestoreAction(p.public.Action) && !current.Installed && p.restore.Before.Installed {
		if p.public.Action == Uninstall && (!current.CanUninstall || !checkedPackage.CanUninstall) {
			return Record{}, errors.New("卸载恢复条件已改变，请重新扫描")
		}
		if !checkedPackage.hasRestorableSystemAPK() {
			return Record{}, errors.New("当前安装版本缺少可靠的系统分区 APK 恢复路径")
		}
		if err := m.installExistingSupported(ctx, fresh.Serial, fresh.User); err != nil {
			return Record{}, err
		}
	}
	userNow, userErr := m.shell(ctx, fresh.Serial, "am", "get-current-user")
	if userErr != nil || strings.TrimSpace(userNow) != strconv.Itoa(fresh.User) {
		return Record{}, errors.New("确认期间手机用户已切换，未执行操作")
	}
	id, err := nonce()
	if err != nil {
		return Record{}, err
	}
	r := Record{ID: id, Serial: fresh.Serial, User: fresh.User, Fingerprint: fresh.Fingerprint, Package: current.Name, Time: time.Now().UTC().Format(time.RFC3339Nano), Status: "pending", Action: p.public.Action, Before: p.before, Identity: proof}
	if p.restore != nil {
		r.Restores = p.restore.ID
	}
	if err := m.writeRecord(r, ".intent.json"); err != nil {
		return Record{}, err
	}
	u := strconv.Itoa(r.User)
	var args []string
	installStep := false
	switch r.Action {
	case Disable:
		args = []string{"pm", "disable-user", "--user", u, r.Package}
	case Uninstall:
		args = []string{"pm", "uninstall", "-k", "--user", u, r.Package}
	case RestoreAction, ReviewRestoreAction:
		if current.Installed == p.restore.Before.Installed && current.EnabledState == p.restore.Before.EnabledState {
			args = nil
		} else if !current.Installed && p.restore.Before.Installed {
			args = []string{"cmd", "package", "install-existing", "--user", u, r.Package}
			installStep = true
		} else {
			args = enabledCommand(u, r.Package, p.restore.Before.EnabledState)
		}
	}
	var runErr error
	if len(args) > 0 {
		_, runErr = m.shell(ctx, r.Serial, args...)
	}
	if runErr != nil {
		r.Status = "uncertain"
		r.Error = "命令未确认成功；请重新扫描。不会自动重试或覆盖当前状态。"
		_ = m.writeRecord(r, ".result.json")
		return r, errors.New(r.Error)
	}
	after, scanErr := m.Scan(ctx, r.Serial)
	got, found := findPackage(after, r.Package)
	installChanged := current.Installed != got.Installed && (r.Action == Uninstall || installStep)
	if scanErr != nil || after.User != r.User || after.Fingerprint != r.Fingerprint || !found || !sameOperationPackage(current, got, installChanged) {
		r.Status = "uncertain"
		r.Error = "操作后无法完整确认状态，请重新扫描；操作记录已保留。"
		_ = m.writeRecord(r, ".result.json")
		return r, errors.New(r.Error)
	}
	// install-existing does not promise the prior explicit enabled mode. Restore
	// it only after verifying the same package, user, signature and installed state.
	if isRestoreAction(r.Action) && installStep && got.Installed && got.EnabledState != p.restore.Before.EnabledState {
		r.After = &got
		r.Status = "restoring"
		if e := m.writeRecord(r, ".step.json"); e != nil {
			return r, errors.New("安装状态已恢复，但检查点未保存；未继续修改启用状态")
		}
		proofAfter, _, e := m.identity(ctx, r.Serial, r.User, got)
		if e != nil || !reflect.DeepEqual(proofAfter, p.identity) {
			scanErr = errors.New("恢复后的 APK 身份无法确认")
		} else {
			check, checkErr := m.Scan(ctx, r.Serial)
			pkg, ok := findPackage(check, r.Package)
			if checkErr != nil || check.User != r.User || check.Fingerprint != r.Fingerprint || !ok || !sameState(got, pkg) || pkg.ProtectedReason != "" {
				scanErr = errors.New("恢复期间用户、包状态或保护角色已改变，未继续修改启用状态")
			} else {
				_, scanErr = m.shell(ctx, r.Serial, enabledCommand(u, r.Package, p.restore.Before.EnabledState)...)
			}
			if scanErr == nil {
				after, scanErr = m.Scan(ctx, r.Serial)
				observed, exists := findPackage(after, r.Package)
				if scanErr != nil || !exists || after.User != r.User || after.Fingerprint != r.Fingerprint || !samePackage(got, observed) {
					scanErr = errors.New("恢复后身份发生变化")
				} else {
					got = observed
				}
			}
		}
	}
	matched := r.Action == Disable && got.Installed && got.EnabledState == 3 || r.Action == Uninstall && !got.Installed || isRestoreAction(r.Action) && got.Installed == p.restore.Before.Installed && got.EnabledState == p.restore.Before.EnabledState
	r.After = &got
	if scanErr != nil || !matched {
		r.Status = "uncertain"
		r.Error = "系统未返回预期结果，请核对操作记录并重新扫描。"
	} else {
		r.Status = "succeeded"
	}
	if e := m.writeRecord(r, ".result.json"); e != nil {
		return r, errors.New("操作已发出，但结果记录未保存；请保留现场并重新扫描")
	}
	if r.Status != "succeeded" {
		return r, errors.New(r.Error)
	}
	return r, nil
}

func enabledCommand(user, pkg string, state int) []string {
	command := map[int]string{0: "default-state", 1: "enable", 2: "disable", 3: "disable-user", 4: "disable-until-used"}[state]
	return []string{"pm", command, "--user", user, pkg}
}

func describeState(p Package) string {
	installed := "未安装"
	if p.Installed {
		installed = "已安装"
	}
	states := map[int]string{0: "系统默认启用状态", 1: "显式启用", 2: "停用", 3: "用户停用", 4: "停用直到使用"}
	return fmt.Sprintf("%s，%s（enabled=%d）", installed, states[p.EnabledState], p.EnabledState)
}

func (m *Manager) Restore(ctx context.Context, r Record) (Record, error) {
	s, err := m.Scan(ctx, r.Serial)
	if err != nil {
		return Record{}, err
	}
	if s.User != r.User {
		return Record{}, errors.New("手机用户已切换")
	}
	current, ok := findPackage(s, r.Package)
	records, historyErr := m.Records(r.Serial, r.User)
	source, available := restoreSource(records, current, s.Fingerprint)
	if !ok || historyErr != nil || !available || source.ID != r.ID && latestRecords(records)[r.Package].ID != r.ID {
		return Record{}, errors.New("原恢复记录已失效，请重新扫描")
	}
	p, err := m.Plan(ctx, s, r.Package, RestoreAction)
	if err != nil {
		return Record{}, err
	}
	return m.Apply(ctx, p)
}

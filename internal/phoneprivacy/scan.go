package phoneprivacy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/privacycatalog"
)

var packageName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$`)
var serialName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var packageLine = regexp.MustCompile(`^package:([A-Za-z0-9_.]+)\s+uid:(\d+)\s*$`)
var dumpPackage = regexp.MustCompile(`^  Package \[([^\]]+)\]`)
var versionCode = regexp.MustCompile(`(?:^|\s)versionCode=(\d+)`)
var appID = regexp.MustCompile(`^(?:appId|userId)=(\d+)`)
var component = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)/[A-Za-z0-9_.$]+`)

func (m *Manager) Devices(ctx context.Context) ([]Device, error) {
	out, err := m.runner.Run(ctx, "devices", "-l")
	if err != nil {
		return nil, err
	}
	var devices []Device
	var unknown []Device
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[1] != "device" || !serialName.MatchString(fields[0]) || strings.HasPrefix(fields[0], "emulator-") {
			continue
		}
		d := Device{Serial: fields[0]}
		for _, f := range fields[2:] {
			if strings.HasPrefix(f, "model:") {
				d.Model = safeText(strings.TrimPrefix(f, "model:"))
			}
			if strings.HasPrefix(f, "transport_id:") {
				d.TransportID = strings.TrimPrefix(f, "transport_id:")
			}
		}
		path, e := m.runner.Run(ctx, "-s", d.Serial, "get-devpath")
		if e != nil || !strings.HasPrefix(strings.TrimSpace(path), "usb:") {
			unknown = append(unknown, d)
			continue
		}
		d.USBPath = safeText(path)
		devices = append(devices, d)
	}
	if len(unknown) > 0 {
		// Windows adb can report "unknown" for a physical USB transport.
		// -d is adb's supported USB-only selector and fails on multiple USB
		// transports. Never infer USB from model or serial syntax alone.
		usbSerial, err := m.runner.Run(ctx, "-d", "get-serialno")
		if err == nil {
			usbSerial = strings.TrimSpace(usbSerial)
			for _, d := range unknown {
				if d.Serial == usbSerial {
					d.USBPath = "verified-by-adb-usb-selector"
					devices = append(devices, d)
				}
			}
		}
		if len(devices) == 0 {
			return nil, errors.New("ADB 未能确认唯一 USB 设备；请仅连接目标 USB 手机后刷新，未按型号或序列号猜测设备类型")
		}
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].Serial < devices[j].Serial })
	return devices, nil
}

func (m *Manager) requireUSB(ctx context.Context, serial string) error {
	if !serialName.MatchString(serial) {
		return errors.New("请选择有效的 USB 设备")
	}
	devices, err := m.Devices(ctx)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if d.Serial == serial {
			return nil
		}
	}
	return errors.New("所选 USB 设备不在线或尚未授权，请重新扫描")
}

func (m *Manager) shell(ctx context.Context, serial string, args ...string) (string, error) {
	a := append([]string{"-s", serial, "shell"}, args...)
	return m.runner.Run(ctx, a...)
}

type parsedPackage struct {
	Package
	stateSeen, versionSeen, uidSeen bool
	app, fieldIndent                int
	requestedIndent                 int
}

func parsePackages(list, dump string, user int) ([]Package, error) {
	uids := map[string]int{}
	for _, line := range strings.Split(list, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		match := packageLine.FindStringSubmatch(line)
		if match == nil || (!packageName.MatchString(match[1]) && match[1] != "android") {
			return nil, errors.New("设备应用清单格式无法确认")
		}
		uid, err := strconv.Atoi(match[2])
		if err != nil || uid < 0 || uid/100000 != user {
			return nil, errors.New("设备应用 UID 与当前用户不一致")
		}
		uids[match[1]] = uid
	}
	if len(uids) == 0 {
		return nil, errors.New("设备没有返回可核对的应用清单")
	}
	parsed := map[string]*parsedPackage{}
	factoryCopies := map[string]bool{}
	section := ""
	sawPackages := false
	userIndent := -1
	var current *parsedPackage
	for _, line := range strings.Split(dump, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line != "" && line[0] != ' ' && line[0] != '\t' {
			// Both the active and factory sections contain identically formatted
			// Package [...] blocks. Only the top-level Packages: section describes
			// the running installation. Unknown sections are never package evidence.
			section = strings.TrimRight(line, " \t")
			current = nil
			userIndent = -1
			if section == "Packages:" {
				if sawPackages {
					return nil, errors.New("设备返回多个活动应用清单，无法确认包身份")
				}
				sawPackages = true
			}
			continue
		}
		if match := dumpPackage.FindStringSubmatch(line); match != nil {
			name := match[1]
			current = nil
			userIndent = -1
			uid, listed := uids[name]
			if !listed {
				continue
			}
			switch section {
			case "Packages:":
				if parsed[name] != nil {
					return nil, errors.New("活动清单中的同名包身份重复")
				}
				current = &parsedPackage{Package: Package{Name: name, Label: name, UID: uid, EnabledState: -1, SigningStatus: "未读取 APK 签名；以下身份依据来自系统包管理器"}, requestedIndent: -1}
				parsed[name] = current
			case "Hidden system packages:", "Disabled system packages:":
				factoryCopies[name] = true
			}
			continue
		}
		if current == nil {
			continue
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent <= userIndent {
			userIndent = -1
		}
		if userIndent >= 0 {
			key, value, ok := strings.Cut(s, ":")
			if ok && (key == "enabledComponents" || key == "disabledComponents") && strings.TrimSpace(value) != "[]" {
				// Android emits these subheadings for explicit component overrides.
				// Uninstall clears both sets. install-existing cannot recreate them.
				current.HasComponentOverrides = true
			}
		}
		if match := appID.FindStringSubmatch(s); match != nil {
			current.app, _ = strconv.Atoi(match[1])
			current.uidSeen = true
		}
		if match := versionCode.FindStringSubmatch(s); match != nil {
			current.Version = match[1]
			current.versionSeen = true
		}
		if strings.HasPrefix(s, "versionName=") {
			current.VersionName = safeText(strings.TrimPrefix(s, "versionName="))
		}
		if strings.HasPrefix(s, "codePath=") {
			current.CodePath = safeText(strings.TrimPrefix(s, "codePath="))
			current.fieldIndent = indent
		}
		if strings.HasPrefix(s, "firstInstallTime=") {
			current.FirstInstallTime = safeText(strings.TrimPrefix(s, "firstInstallTime="))
		}
		if strings.HasPrefix(s, "lastUpdateTime=") {
			current.LastUpdateTime = safeText(strings.TrimPrefix(s, "lastUpdateTime="))
		}
		if strings.HasPrefix(s, "flags=[") || strings.HasPrefix(s, "pkgFlags=[") {
			for _, flag := range strings.Fields(strings.Trim(s[strings.Index(s, "[")+1:], "]")) {
				switch flag {
				case "SYSTEM":
					current.System = true
				case "UPDATED_SYSTEM_APP":
					current.UpdatedSystem = true
				}
			}
		}
		if strings.Contains(s, "android.permission.INTERNET") {
			current.Network = true
		}
		// An install or runtime grant, including one held by a shared UID,
		// is not a manifest permission requested by this particular package.
		if indent <= current.requestedIndent {
			current.requestedIndent = -1
		}
		if s == "requested permissions:" && indent == current.fieldIndent {
			current.requestedIndent = indent
		} else if current.requestedIndent >= 0 && strings.HasPrefix(s, "android.permission.") && packageName.MatchString(s) && !containsString(current.DeclaredPermissions, s) {
			current.DeclaredPermissions = append(current.DeclaredPermissions, s)
		}
		if indent == current.fieldIndent && strings.HasPrefix(s, fmt.Sprintf("User %d:", user)) {
			userIndent = indent
			var installed, enabled bool
			for _, field := range strings.Fields(s) {
				switch {
				case strings.HasPrefix(field, "installed="):
					v := strings.TrimPrefix(field, "installed=")
					if v == "true" || v == "false" {
						current.Installed = v == "true"
						installed = true
					}
				case strings.HasPrefix(field, "enabled="):
					n, e := strconv.Atoi(strings.TrimPrefix(field, "enabled="))
					if e == nil && n >= 0 && n <= 4 {
						current.EnabledState = n
						enabled = true
					}
				}
			}
			current.stateSeen = installed && enabled
		}
	}
	if len(parsed) == 0 {
		return nil, errors.New("设备没有返回可核对的活动应用清单")
	}
	groups := map[int][]string{}
	network := map[int]bool{}
	for name, uid := range uids {
		groups[uid] = append(groups[uid], name)
		if p := parsed[name]; p != nil && p.Network {
			network[uid] = true
		}
	}
	var result []Package
	for name, uid := range uids {
		p := parsed[name]
		if p == nil {
			p = &parsedPackage{Package: Package{Name: name, Label: name, UID: uid, EnabledState: -1, SigningStatus: "系统未返回包详情"}}
		}
		p.Network = network[uid]
		p.UpdatedSystem = p.UpdatedSystem || factoryCopies[name]
		p.SharedPackages = append([]string(nil), groups[uid]...)
		sort.Strings(p.SharedPackages)
		p.IdentityComplete = p.stateSeen && p.versionSeen && p.uidSeen && p.app == uid%100000 && safeAPKPath(p.CodePath) && p.LastUpdateTime != ""
		result = append(result, p.Package)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

var criticalPackages = map[string]bool{
	"android": true, "com.android.shell": true, "com.android.settings": true, "com.android.systemui": true,
	"com.android.phone": true, "com.android.server.telecom": true, "com.android.providers.telephony": true,
	"com.android.providers.settings": true, "com.android.providers.contacts": true, "com.android.providers.downloads": true,
	"com.android.providers.media": true, "com.android.providers.media.module": true, "com.android.permissioncontroller": true,
	"com.google.android.permissioncontroller": true, "com.android.packageinstaller": true, "com.google.android.packageinstaller": true,
	"com.android.networkstack": true, "com.google.android.networkstack": true, "com.android.networkstack.tethering": true,
	"com.google.android.gms": true, "com.google.android.gsf": true, "local.lazywolf.client": true,
	"com.miui.securitycenter": true, "com.miui.guardprovider": true, "com.xiaomi.xmsf": true,
	"com.oplus.safecenter": true, "com.coloros.safecenter": true, "com.oppo.safe": true,
}

func (m *Manager) protections(ctx context.Context, serial string, user int) (map[string]bool, error) {
	protected := map[string]bool{}
	for p := range criticalPackages {
		protected[p] = true
	}
	u := strconv.Itoa(user)
	queries := [][]string{
		{"cmd", "package", "resolve-activity", "--brief", "--user", u, "-a", "android.intent.action.MAIN", "-c", "android.intent.category.HOME"},
		{"settings", "--user", u, "get", "secure", "default_input_method"},
		{"settings", "--user", u, "get", "secure", "enabled_input_methods"},
		{"dumpsys", "device_policy"},
	}
	for i, args := range queries {
		out, err := m.shell(ctx, serial, args...)
		if err != nil || rejectedOutput(out) {
			return nil, errors.New("无法核对桌面、输入法或设备管理策略，已锁定处置操作")
		}
		matches := component.FindAllStringSubmatch(out, -1)
		if i < 2 && len(matches) == 0 {
			return nil, errors.New("无法确认当前桌面或输入法，已锁定处置操作")
		}
		if i == 3 && !strings.Contains(out, "Device Policy Manager state:") {
			return nil, errors.New("设备管理策略格式无法确认，已锁定处置操作")
		}
		for _, match := range matches {
			protected[match[1]] = true
		}
	}
	rolePackages, err := m.roleHolders(ctx, serial, user)
	if err != nil {
		return nil, err
	}
	for pkg := range rolePackages {
		protected[pkg] = true
	}
	return protected, nil
}

func rejectedOutput(out string) bool {
	lower := strings.ToLower(out)
	for _, phrase := range []string{"permission denial", "permission denied", "securityexception", "unknown command", "error: could not", "error: cannot"} {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

func (m *Manager) Scan(ctx context.Context, serial string) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := m.requireUSB(ctx, serial); err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{Serial: serial}
	user, err := m.shell(ctx, serial, "am", "get-current-user")
	if err != nil {
		return s, err
	}
	s.User, err = strconv.Atoi(strings.TrimSpace(user))
	if err != nil || s.User < 0 || s.User > 21474 {
		return s, errors.New("无法确认手机当前用户")
	}
	fingerprint, err := m.shell(ctx, serial, "getprop", "ro.build.fingerprint")
	if err != nil {
		return s, err
	}
	s.Fingerprint = safeText(fingerprint)
	if s.Fingerprint == "" || len(s.Fingerprint) > 4096 {
		return s, errors.New("无法确认设备系统身份")
	}
	list, err := m.shell(ctx, serial, "pm", "list", "packages", "-U", "-u", "--user", strconv.Itoa(s.User))
	if err != nil {
		return s, err
	}
	dump, err := m.shell(ctx, serial, "dumpsys", "package")
	if err != nil {
		return s, err
	}
	packages, err := parsePackages(list, dump, s.User)
	if err != nil {
		return s, err
	}
	protected, protectErr := m.protections(ctx, serial, s.User)
	s.ProtectionComplete = protectErr == nil
	if protectErr != nil {
		s.Warnings = append(s.Warnings, protectErr.Error())
	}
	records, historyErr := m.Records(serial, s.User)
	if historyErr != nil {
		s.ProtectionComplete = false
		s.Warnings = append(s.Warnings, "处置记录无法读取，已锁定变更和恢复操作")
	}
	latest := latestRecords(records)
	for _, p := range packages {
		r, hasRecord := latest[p.Name]
		if !p.Installed && !hasRecord {
			continue
		}
		p.Evidence = privacycatalog.Match(p.Name)
		if !p.Network && !hasRecord && !isCarrierSMSCandidate(p) {
			continue
		}
		if !p.Installed && hasRecord {
			p.APKPaths = append([]string(nil), r.Before.APKPaths...)
		}
		switch {
		case !s.ProtectionComplete:
			p.ProtectedReason = "保护状态不完整"
		case !p.IdentityComplete:
			p.ProtectedReason = "包身份或当前用户状态不完整"
		case p.UID%100000 < 10000:
			p.ProtectedReason = "系统 UID，禁止停用或卸载"
		case len(p.SharedPackages) > 1:
			p.ProtectedReason = "共享 UID，禁止单包处置"
		case protected[p.Name]:
			p.ProtectedReason = "系统关键组件、默认应用或设备管理员"
		}
		p.CanDisable = p.ProtectedReason == "" && p.Installed && (p.EnabledState == 0 || p.EnabledState == 1)
		p.CanUninstall = p.ProtectedReason == "" && p.Installed && p.hasRestorableSystemAPK() && !p.HasComponentOverrides
		_, canRestore := restoreSource(records, p, s.Fingerprint)
		p.CanRestore = p.ProtectedReason == "" && canRestore
		_, hasUnfinishedRestore := recoveryOriginal(records, p, s.Fingerprint)
		p.NeedsRecoveryReview = p.ProtectedReason == "" && !canRestore && hasUnfinishedRestore
		if p.NeedsRecoveryReview {
			p.RecoveryWarning = "上次恢复中断，当前状态可能包含之后的手动修改。可点核对恢复，确认当前与目标状态后再处理。"
		}
		s.Packages = append(s.Packages, p)
	}
	userAfter, err := m.shell(ctx, serial, "am", "get-current-user")
	if err != nil || strings.TrimSpace(userAfter) != strconv.Itoa(s.User) {
		return Snapshot{}, errors.New("扫描期间手机用户已切换，请重新扫描")
	}
	return s, nil
}

var apkPath = regexp.MustCompile(`^/[A-Za-z0-9_./~+=,@:-]+$`)

func isCarrierSMSCandidate(p Package) bool {
	// A system update can move the active APK into /data/app. It is still
	// discoverable; uninstall eligibility separately requires a recoverable APK.
	if !p.System || (!systemAPKPath(p.CodePath) && !p.UpdatedSystem) || !containsString(p.DeclaredPermissions, "android.permission.SEND_SMS") {
		return false
	}
	for _, rule := range p.Evidence {
		if rule.Category == "carrier-registration" {
			return true
		}
	}
	return false
}

func safeAPKPath(p string) bool {
	return apkPath.MatchString(p) && !strings.Contains(p, "/../") && !strings.HasSuffix(p, "/..")
}
func systemAPKPath(p string) bool {
	if !safeAPKPath(p) {
		return false
	}
	for _, prefix := range []string{"/system/", "/product/", "/system_ext/", "/vendor/", "/odm/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func findPackage(s Snapshot, name string) (Package, bool) {
	for _, p := range s.Packages {
		if p.Name == name {
			return p, true
		}
	}
	return Package{}, false
}
func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

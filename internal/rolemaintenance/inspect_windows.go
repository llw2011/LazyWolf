//go:build windows

// Package rolemaintenance recognizes the two machine roles owned by setup.
// Neither a connected client, an upstream relay nor a retained data directory
// is an uninstall target.
package rolemaintenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"lazywolf/internal/wininstall"
	"lazywolf/internal/winlocal"
)

type Role string

const (
	Host  Role = "Host"
	Relay Role = "Relay"
)

type spec struct {
	label, service, program, dataKey, appID string
}

func (r Role) spec() spec {
	switch r {
	case Host:
		return spec{"家庭主机", "LazyWolf", "lazywolf.exe", "HomeData", "{6B38420C-354B-4AEB-B127-4925F4603862}"}
	case Relay:
		return spec{"独立中继", "LazyWolfRelay", "lazywolf-relay.exe", "RelayData", "{E88160F0-3522-4A6F-8A81-225A4376F123}"}
	}
	return spec{}
}

func (r Role) Label() string { return r.spec().label }

type Info struct {
	Role               Role
	Installed, Running bool
	Version, Problem   string
	identity           string
	pid                uint32
}

func (i Info) CanRemove() bool {
	return i.Installed && i.Problem == "" && i.identity != "" && i.Role.Label() != ""
}

const unsafeInstall = "无法核对安装记录，请用原安装包修复后再试。"
const setupKey = `SOFTWARE\LazyWolf\Setup\`
const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`

var versionPattern = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)

func programFiles() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || !winlocal.Valid(filepath.Join(base, "LazyWolf")) {
		return ""
	}
	return base
}

func roleKey(path string) (registry.Key, error) {
	return registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
}

func value(k registry.Key, name string) string {
	v, t, err := k.GetStringValue(name)
	if err != nil || t != registry.SZ || strings.ContainsRune(v, 0) {
		return ""
	}
	return v
}

func (s spec) open(extra uint32) (*mgr.Service, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(scm)
	h, err := windows.OpenService(scm, windows.StringToUTF16Ptr(s.service), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS|extra)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: s.service, Handle: h}, nil
}

func (r Role) matches(dir string, c mgr.Config) bool {
	if c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || !strings.EqualFold(c.ServiceStartName, "LocalSystem") {
		return false
	}
	args, err := windows.DecomposeCommandLine(c.BinaryPathName)
	s := r.spec()
	if err != nil || len(args) < 2 || !strings.EqualFold(args[0], filepath.Join(dir, s.program)) {
		return false
	}
	if r == Relay {
		return len(args) == 2 && args[1] == "-windows-relay-service"
	}
	return r == Host && len(args) == 11 && args[1] == "-windows-service" && strings.EqualFold(args[2], s.service) &&
		args[3] == "run" && args[4] == "-console" && args[5] == "127.0.0.1:7660" &&
		args[6] == "-data" && strings.EqualFold(args[7], filepath.Join(dir, "DATA")) &&
		args[8] == "-wg-listen" && args[9] == "0.0.0.0" && args[10] == "-allow-lan"
}

func uninstallMatches(dir, raw string) bool {
	args, err := windows.DecomposeCommandLine(raw)
	return err == nil && len(args) == 1 && strings.EqualFold(args[0], filepath.Join(dir, "unins000.exe"))
}

func digest(path string) (string, error) {
	f, err := winlocal.OpenLocked(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Bind both confirmations to a specific install and Inno's uninstall data,
// not just a service name. The helper repeats these checks after elevation.
func (r Role) fingerprint(ctx context.Context, dir, version, expectedHash string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s:%s:", r, version)
	for idx, name := range []string{r.spec().program, "unins000.exe", "unins000.dat", "unins000.msg"} {
		file := filepath.Join(dir, name)
		if name == "unins000.msg" {
			if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		if ctx.Err() != nil || wininstall.CheckObjectLinks(file, false, false, 1) != nil {
			return ""
		}
		sum, err := digest(file)
		if err != nil || idx == 0 && !strings.EqualFold(sum, expectedHash) {
			return ""
		}
		fmt.Fprint(h, sum)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Inspect never starts anything, reads DATA or asks for elevation.
func Inspect(ctx context.Context, r Role) Info {
	i := Info{Role: r, Problem: unsafeInstall}
	s := r.spec()
	base := programFiles()
	if s.label == "" || ctx.Err() != nil || base == "" {
		return i
	}
	dir := filepath.Join(base, s.service)
	setup, e1 := roleKey(setupKey + string(r))
	if e1 == nil {
		defer setup.Close()
	}
	un, e2 := roleKey(uninstallKey + s.appID + "_is1")
	if e2 == nil {
		defer un.Close()
	}
	service, e3 := s.open(0)
	if e3 == nil {
		defer service.Close()
	}
	if errors.Is(e1, registry.ErrNotExist) && errors.Is(e2, registry.ErrNotExist) && errors.Is(e3, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return Info{Role: r}
	}
	i.Installed = e1 == nil || e2 == nil || e3 == nil
	if e1 != nil || e2 != nil || e3 != nil {
		return i
	}
	if _, _, err := setup.GetValue("Incomplete", nil); !errors.Is(err, registry.ErrNotExist) {
		return i
	}
	dataKey, err := roleKey(`SOFTWARE\LazyWolf\` + s.dataKey)
	if err != nil {
		return i
	}
	defer dataKey.Close()
	version := value(setup, "Version")
	if !versionPattern.MatchString(version) || value(un, "DisplayVersion") != version ||
		value(un, "DisplayName") != "懒狼 · "+s.label ||
		!strings.EqualFold(strings.TrimSuffix(value(un, "InstallLocation"), `\`), dir) ||
		!strings.EqualFold(value(setup, "Path"), dir) ||
		!strings.EqualFold(value(dataKey, "Path"), filepath.Join(dir, "DATA")) ||
		!uninstallMatches(dir, value(un, "UninstallString")) {
		return i
	}
	c, err := service.Config()
	if err != nil || !r.matches(dir, c) || wininstall.CheckObjectLinks(base, true, true, 1) != nil ||
		wininstall.CheckObjectLinks(dir, true, true, 1) != nil {
		return i
	}
	i.Version = version
	i.identity = r.fingerprint(ctx, dir, version, value(setup, "FileHash"))
	if i.identity == "" {
		return i
	}
	st, err := service.Query()
	if err != nil {
		return i
	}
	switch {
	case st.State == svc.Running && st.ProcessId != 0:
		i.Running, i.pid = true, st.ProcessId
	case st.State == svc.Stopped && st.ProcessId == 0:
	default:
		i.Problem = "服务正在切换状态，请稍后重试。"
		return i
	}
	i.Problem = ""
	return i
}

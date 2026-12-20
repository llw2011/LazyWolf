//go:build windows

package rolemaintenance

import (
	"context"
	"debug/buildinfo"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/localhostrole"
	"lazywolf/internal/portowner"
	"lazywolf/internal/winlocal"
)

// Runtime is evidence for display only. In particular, neither a matching
// process nor a version returned by /healthz can make Info.CanRemove true.
type RuntimeState uint8

const (
	Unknown RuntimeState = iota
	Absent
	Stopped
	Changing
	Running
)

type Runtime struct {
	State         RuntimeState
	Version       string
	Port          uint16
	ForegroundPID uint32
}

type Overview struct {
	HostInstall, RelayInstall Info
	Host, Embedded, Relay     Runtime
	// Only the separate, strict local console check may enable management.
	Console localhostrole.State
}

// HasLocalHost is a fail-closed policy check, not permission to read data.
// Do not silently contact a public site when a host is stopped, unverified
// or installed by hand. It doesn't contact listeners or probe the relay.
func HasLocalHost(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	i := Inspect(ctx, Host)
	if i.Installed || i.Problem != "" {
		return true
	}
	switch localhostrole.Inspect(ctx) {
	case localhostrole.Missing, localhostrole.Retained, localhostrole.PortBusy, localhostrole.UDPBusy:
	default:
		return true
	}
	host := instance{noService: true}
	findManual(ctx, &host, &instance{})
	return host.State == Running || ctx.Err() != nil
}

func Observe(ctx context.Context) Overview {
	view := Overview{
		HostInstall:  Inspect(ctx, Host),
		RelayInstall: Inspect(ctx, Relay),
		Console:      localhostrole.Inspect(ctx),
	}
	// A legacy service often has no Inno metadata. Don't send the user to
	// setup or offer a second installation over an unrecognized service.
	host := serviceRuntime(view.HostInstall, view.Console)
	standalone := serviceRuntime(view.RelayInstall, localhostrole.Unavailable)
	if host.noService || standalone.noService {
		findManual(ctx, &host, &standalone)
	}
	view.Host, view.Relay = host.Runtime, standalone.Runtime
	switch host.State {
	case Stopped, Absent, Changing:
		view.Embedded.State = host.State
	case Running:
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		version, embedded := inspectHostPorts(probeCtx, host.pid, host.console, host.plain)
		if version != "" {
			view.Host.Version = version
		}
		view.Embedded = embedded
	}
	return view
}

type instance struct {
	Runtime
	pid       uint32
	console   uint16
	plain     bool
	noService bool
}

func serviceRuntime(i Info, console localhostrole.State) instance {
	var result instance
	r := i.Role
	service, err := r.spec().open(0)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		result.noService = true
		if !i.Installed && i.Problem == "" {
			result.State = Absent
		}
		return result
	}
	if err != nil {
		return result
	}
	defer service.Close()
	cfg, err := service.Config()
	if err != nil || cfg.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS {
		return result
	}
	args, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
	if err != nil || len(args) < 2 {
		return result
	}
	if r == Host {
		if len(args) < 4 || args[1] != "-windows-service" || !strings.EqualFold(args[2], r.spec().service) || args[3] != "run" {
			return result
		}
		result.console, result.plain = consoleOptions(args[4:])
	} else if r != Relay || args[1] != "-windows-relay-service" {
		return result
	}
	// Info.Version belongs to the installer. A desktop-only release can
	// package an unchanged host and relay. Only show a verified runtime version.
	knownConsole := r == Host && (console == localhostrole.Running || console == localhostrole.Stopped)
	if !i.CanRemove() && !knownConsole && !isRoleImage(args[0], r) {
		return result
	}
	st, err := service.Query()
	if err != nil {
		return result
	}
	result.State = serviceState(st)
	if result.State == Running {
		result.pid = st.ProcessId
	}
	return result
}

func serviceState(s svc.Status) RuntimeState {
	switch {
	case s.State == svc.Running && s.ProcessId != 0:
		return Running
	case s.State == svc.Stopped && s.ProcessId == 0:
		return Stopped
	case s.State == svc.StartPending || s.State == svc.StopPending:
		return Changing
	}
	return Unknown
}

// The CLI and the panel can have the same file name. Check the actual Go
// command identity and its own listeners. Never execute or elevate the file.
func isRoleImage(path string, role Role) bool {
	f, err := winlocal.OpenLocked(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := buildinfo.Read(f)
	return err == nil && b.Path == "lazywolf/cmd/"+strings.TrimSuffix(role.spec().program, ".exe")
}

var manualName = regexp.MustCompile("(?i)^lazywolf(-relay)?(-[0-9]+[.][0-9]+[.][0-9]+-windows-amd64)?[.]exe$")

func findManual(ctx context.Context, host, standalone *instance) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil && ctx.Err() == nil; err = windows.Process32Next(snap, &e) {
		name := windows.UTF16ToString(e.ExeFile[:])
		match := manualName.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		dst, role := host, Host
		if match[1] != "" {
			dst, role = standalone, Relay
		}
		if dst.noService {
			if v, ok := manualInstance(e.ProcessID, name, role); ok {
				*dst = v
			}
		}
	}
}

func manualInstance(pid uint32, name string, role Role) (instance, bool) {
	var none instance
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return none, false
	}
	defer windows.CloseHandle(p)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(p, 0, &buf[0], &n) != nil {
		return none, false
	}
	path := windows.UTF16ToString(buf[:n])
	if !strings.EqualFold(filepath.Base(path), name) || !isRoleImage(path, role) {
		return none, false
	}
	ports, err := portowner.ListeningTCP(pid)
	if err != nil || len(ports) == 0 || role == Relay && len(ports) != 2 {
		return none, false
	}
	if code, err := windows.WaitForSingleObject(p, 0); err != nil || code != uint32(windows.WAIT_TIMEOUT) {
		return none, false
	}
	v := instance{Runtime: Runtime{State: Running, ForegroundPID: pid}, pid: pid}
	if role == Host {
		v.console, v.plain = manualConsole(processArguments(p))
		if v.console == 0 || !slices.Contains(ports, v.console) {
			return none, false
		}
	}
	return v, true
}

// Only used after checking the image of a local host candidate. Never log
// or retain the command line. A client forward can use the very same exe.
func processArguments(p windows.Handle) []string {
	var data struct {
		header windows.NTUnicodeString
		text   [32768]uint16
	}
	var used uint32
	size := uint32(unsafe.Sizeof(data))
	if windows.NtQueryInformationProcess(p, windows.ProcessCommandLineInformation, unsafe.Pointer(&data), size, &used) != nil ||
		used > size || data.header.Buffer != &data.text[0] || data.header.Length%2 != 0 ||
		uint32(unsafe.Sizeof(data.header))+uint32(data.header.Length) > used {
		return nil
	}
	defer clear(data.text[:])
	args, err := windows.DecomposeCommandLine(windows.UTF16ToString(data.text[:data.header.Length/2]))
	if err != nil {
		return nil
	}
	return args
}

func manualConsole(args []string) (uint16, bool) {
	if len(args) >= 4 && args[1] == "-windows-service" {
		args = args[2:]
	}
	if len(args) < 2 || args[1] != "run" {
		return 0, false
	}
	return consoleOptions(args[2:])
}

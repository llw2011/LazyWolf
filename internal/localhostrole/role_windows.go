//go:build windows

// Package localhostrole recognizes the Windows home host installed on this
// computer. Neither invitations nor connected clients supply its address.
package localhostrole

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"lazywolf/internal/portowner"
	"lazywolf/internal/winelevate"
	"lazywolf/internal/wininstall"
)

type State uint8

const (
	Unavailable State = iota
	Missing
	Stopped
	Starting // A service transition, including a pending stop.
	Running
	Incomplete
	PortBusy
	Retained // Uninstalled, with a registered DATA directory.
	UDPBusy
)

const (
	serviceName = "LazyWolf"
	consoleAddr = "127.0.0.1:7660"
	consolePort = 7660
	defaultUDP  = 51888
	ConsoleURL  = "https://" + consoleAddr + "/"
)

var (
	ErrCanceled = errors.New("已取消管理员确认")
	errNotReady = errors.New("家庭主机尚未就绪")
)

// Inspect only reads local state. Do not suggest installing over an
// inaccessible service or a broken registration.
func Inspect(ctx context.Context) State {
	if ctx.Err() != nil {
		return Unavailable
	}
	s, err := openService(0)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return noService()
	}
	if err != nil {
		return Unavailable
	}
	defer s.Close()
	return inspectService(s)
}

// UpdateRoot is deliberately narrower than display detection. Never let a
// caller supply a directory to an elevated reader, including via flags in a
// user-writable service or a stale uninstall registration.
func UpdateRoot(ctx context.Context) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	s, err := openService(0)
	if err != nil {
		return "", errNotReady
	}
	defer s.Close()
	exe, err := installedImage()
	if err != nil || inspectService(s) != Running {
		return "", errNotReady
	}
	c, err := s.Config()
	if err != nil || !matchesHost(c, exe) {
		return "", errNotReady
	}
	args, err := windows.DecomposeCommandLine(c.BinaryPathName)
	data := filepath.Join(filepath.Dir(exe), "DATA")
	if err != nil || !usesLocalData(args[4:], data) {
		return "", errNotReady
	}
	return filepath.Join(data, "updates"), nil
}

func usesLocalData(args []string, data string) bool {
	found := false
	for i := 0; i < len(args); i++ {
		k, v, assigned := strings.Cut(args[i], "=")
		if k != "-data" && k != "--data" {
			continue
		}
		if !assigned {
			i++
			if i == len(args) {
				return false
			}
			v = args[i]
		}
		if found || !strings.EqualFold(v, data) {
			return false
		}
		found = true
	}
	return found
}

func openService(extra uint32) (*mgr.Service, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(manager)
	name, _ := windows.UTF16PtrFromString(serviceName)
	h, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG|extra)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: serviceName, Handle: h}, nil
}

func installedImage() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || len(filepath.VolumeName(base)) != 2 || !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return "", errNotReady
	}
	drive, err := windows.UTF16PtrFromString(base[:3])
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return "", errNotReady
	}
	return filepath.Join(base, serviceName, "lazywolf.exe"), nil
}

func noService() State {
	// The HomeData key survives a normal uninstall. Only the setup role
	// key or executable indicate a partial installation.
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\LazyWolf\Setup\Host`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err == nil {
		key.Close()
		return Incomplete
	}
	if !errors.Is(err, registry.ErrNotExist) {
		return Unavailable
	}
	exe, err := installedImage()
	if err != nil {
		return Unavailable
	}
	// Check the parent first. Even a read-only Lstat on the executable
	// would follow a junction at the role directory.
	dir := filepath.Dir(exe)
	if _, err = os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return checkPort(Missing)
	}
	if err != nil || wininstall.CheckObjectLinks(dir, true, true, 1) != nil {
		return Unavailable
	}
	if _, err = os.Lstat(exe); err == nil {
		return Incomplete
	} else if !errors.Is(err, os.ErrNotExist) {
		return Unavailable
	}
	return checkPort(dataState(dir, registeredDataPath))
}

func registeredDataPath() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\LazyWolf\HomeData`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "", err
	}
	defer key.Close()
	path, kind, err := key.GetStringValue("Path")
	if err == nil && kind != registry.SZ {
		return "", registry.ErrUnexpectedType
	}
	return path, err
}

// Match the installer's RetainedData check. Look up just the directory
// entry from its verified parent. A standard user has no access inside
// DATA, and a registry value alone can outlive a deleted directory.
func dataState(dir string, registered func() (string, error)) State {
	data := filepath.Join(dir, "DATA")
	p, err := windows.UTF16PtrFromString(data)
	if err != nil {
		return Unavailable
	}
	var entry windows.Win32finddata
	h, err := windows.FindFirstFile(p, &entry)
	if errors.Is(err, os.ErrNotExist) {
		return Missing
	}
	if err != nil {
		return Unavailable
	}
	windows.FindClose(h)
	if entry.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return Incomplete
	}
	path, err := registered()
	if errors.Is(err, registry.ErrNotExist) || errors.Is(err, registry.ErrUnexpectedType) {
		return Incomplete
	}
	if err != nil {
		return Unavailable
	}
	if !strings.EqualFold(strings.TrimSuffix(path, `\`), data) {
		return Incomplete
	}
	return Retained
}

func checkPort(next State) State {
	return checkPorts(next, portowner.LocalTCPAvailable, portowner.UDPv4Available)
}

func checkPorts(next State, tcp, udp func(uint16) (bool, bool)) State {
	if next != Missing && next != Retained && next != Stopped {
		return next
	}
	if free, known := tcp(consolePort); !known {
		return Unavailable
	} else if !free {
		return PortBusy
	}
	// Only a clean install uses the known default. Existing configurations
	// may have another port and must remain private to the service.
	if next == Missing {
		if free, known := udp(defaultUDP); !known {
			return Unavailable
		} else if !free {
			return UDPBusy
		}
	}
	return next
}

func matchesHost(c mgr.Config, exe string) bool {
	if c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || !strings.EqualFold(c.ServiceStartName, "LocalSystem") {
		return false
	}
	args, err := windows.DecomposeCommandLine(c.BinaryPathName)
	if err != nil || len(args) < 4 || !strings.EqualFold(args[0], exe) ||
		args[1] != "-windows-service" || !strings.EqualFold(args[2], serviceName) || args[3] != "run" {
		return false
	}
	// The setup program registers the HTTPS loopback console. Never use an
	// arbitrary address (or a second override) from service arguments.
	seen, tls := false, false
	for i := 4; i < len(args); i++ {
		key, value, assigned := strings.Cut(args[i], "=")
		switch key {
		case "-windows-service", "--windows-service", "-insecure-http", "--insecure-http":
			return false
		case "-allow-lan", "--allow-lan":
			// Legacy loopback services without this flag serve HTTP.
			// Never open the fixed HTTPS management URL for those.
			tls = !assigned || value == "true" || value == "1"
		case "-console", "--console":
			if !assigned {
				i++
				if i == len(args) {
					return false
				}
				value = args[i]
			}
			if seen || value != consoleAddr {
				return false
			}
			seen = true
		}
	}
	return seen && tls
}

func inspectService(s *mgr.Service) State {
	c, err := s.Config()
	if err != nil {
		return Unavailable
	}
	exe, err := installedImage()
	if err != nil || !matchesHost(c, exe) {
		return Incomplete
	}
	for p := filepath.Dir(exe); filepath.Dir(p) != p; p = filepath.Dir(p) {
		if wininstall.CheckObjectLinks(p, true, true, 1) != nil {
			return Incomplete
		}
	}
	if wininstall.CheckObjectLinks(exe, false, false, 1) != nil {
		return Incomplete
	}
	st, err := s.Query()
	if err != nil {
		return Unavailable
	}
	return classify(st, c.StartType, checkPort, portowner.OwnsLoopback)
}

func classify(st svc.Status, startup uint32, free func(State) State, owns func(uint32, []uint16, []uint16) bool) State {
	switch st.State {
	case svc.StartPending, svc.StopPending:
		return Starting
	case svc.Stopped:
		if startup == windows.SERVICE_DISABLED || st.ProcessId != 0 {
			return Unavailable
		}
		return free(Stopped)
	case svc.Running:
		// The server signals RUNNING only after the engine, TLS and console
		// are ready. Require the same PID to own the sole loopback listener.
		if st.ProcessId != 0 && owns(st.ProcessId, []uint16{consolePort}, nil) {
			return Running
		}
		return Incomplete
	default:
		return Unavailable
	}
}

// Start requests a start, never installs or reconfigures a service. Call
// Ready before launching a browser, even after a successful administrator prompt.
func Start(ctx context.Context, hwnd uintptr) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s, err := openService(windows.SERVICE_START)
	elevate := errors.Is(err, windows.ERROR_ACCESS_DENIED)
	if elevate {
		s, err = openService(0)
	}
	if err != nil {
		return err
	}
	defer s.Close()
	switch inspectService(s) {
	case Starting, Running:
		return nil
	case Stopped:
		// Retain the verified handle across elevation so the service name
		// cannot be deleted and recycled while Windows asks for consent.
	default:
		return errNotReady
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !elevate {
		err = s.Start()
		if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return nil
		}
		return err
	}
	return startElevated(ctx, hwnd, winelevate.Run)
}

func startElevated(ctx context.Context, hwnd uintptr, run func(uintptr, string, string, func()) (uint32, error)) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	code, err := run(hwnd, filepath.Join(system, "sc.exe"), "start "+serviceName, nil)
	if errors.Is(err, context.Canceled) {
		return ErrCanceled
	}
	if err != nil {
		return err
	}
	if code != 0 && code != uint32(windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return errNotReady
	}
	return ctx.Err()
}

var statusChanged = windows.NewCallback(func(_ uint32, event uintptr) uintptr {
	_ = windows.SetEvent(windows.Handle(event))
	return 0
})

// Ready observes SCM notifications only while the service is transitioning.
// Subscribe before rechecking so a very fast service start is never missed.
func Ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s, err := openService(0)
	if err != nil {
		return err
	}
	defer s.Close()
	switch inspectService(s) {
	case Running:
		return ctx.Err()
	case Starting:
		// Recheck below after subscribing.
	default:
		return errNotReady
	}
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	var sub uintptr
	if err := windows.SubscribeServiceChangeNotifications(s.Handle, windows.SC_EVENT_STATUS_CHANGE, statusChanged, uintptr(event), &sub); err != nil {
		return err
	}
	defer windows.UnsubscribeServiceChangeNotifications(sub)
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = windows.SetEvent(event)
		close(done)
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()
	return waitReady(ctx, func() State { return inspectService(s) }, func() error {
		_, err := windows.WaitForSingleObject(event, windows.INFINITE)
		return err
	})
}

func waitReady(ctx context.Context, inspect func() State, wait func() error) error {
	for ctx.Err() == nil {
		switch inspect() {
		case Running:
			return ctx.Err()
		case Starting:
			if err := wait(); err != nil {
				return err
			}
		default:
			return errNotReady
		}
	}
	return ctx.Err()
}

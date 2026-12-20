//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"lazywolf/internal/homebrowser/browserhost"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
)

const defaultServiceName = "LazyWolf"

var (
	kernel32FreeConsole = windowsAPIKernel32().NewProc("FreeConsole")
)

func windowsAPIKernel32() *syscall.LazyDLL {
	return syscall.NewLazyDLL("kernel32.dll")
}

func freeConsole() {
	_, _, _ = kernel32FreeConsole.Call()
}

func maybeRunWindowsService() (int, bool) {
	// The website's low-privilege verifier never starts a home host, even
	// if someone supplies an invalid service command line.
	if len(os.Args) >= 3 && os.Args[1] == "service" && os.Args[2] == "run-reach" {
		return runReachService(), true
	}
	if code, handled := browserhost.TryWorker(os.Args[1:]); handled {
		return code, true
	}
	ok, err := svc.IsWindowsService()
	if err != nil || !ok {
		return 0, false
	}
	// Detach any console the SCM may have attached so no window flashes.
	freeConsole()
	name := serviceNameFromArgs(os.Args)
	h := &windowsService{}
	if err := svc.Run(name, h); err != nil {
		return 1, true
	}
	return h.exitCode, true
}

// serviceNameFromArgs reads an optional "-windows-service <name>" pair from
// the ImagePath arguments so isolated test services can use a non-default name.
func serviceNameFromArgs(argv []string) string {
	for i := 1; i+1 < len(argv); i++ {
		if argv[i] == "-windows-service" {
			if n := strings.TrimSpace(argv[i+1]); n != "" {
				return n
			}
		}
	}
	if n := strings.TrimSpace(os.Getenv("LAZYWOLF_SERVICE_NAME")); n != "" {
		return n
	}
	return defaultServiceName
}

type windowsService struct {
	exitCode int
}

func (m *windowsService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (ssec bool, errno uint32) {
	browserhost.EnableServiceWorker()
	return m.execute(r, changes, func(ctx context.Context, ready chan<- struct{}, desktop <-chan struct{}) int {
		return cmdRunWithStop(serviceRunArgs(os.Args), ctx, ready, desktop)
	})
}

func (m *windowsService) execute(r <-chan svc.ChangeRequest, changes chan<- svc.Status, run func(context.Context, chan<- struct{}, <-chan struct{}) int) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange
	changes <- svc.Status{State: svc.StartPending, WaitHint: 20000}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	ready := make(chan struct{})
	desktop := make(chan struct{}, 1)
	go func(ch chan<- struct{}) { done <- run(ctx, ch, desktop) }(ready)
	for {
		select {
		case <-ready:
			ready = nil
			changes <- svc.Status{State: svc.Running, Accepts: accepts}
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.SessionChange:
				switch c.EventType {
				case windows.WTS_CONSOLE_CONNECT, windows.WTS_CONSOLE_DISCONNECT,
					windows.WTS_REMOTE_CONNECT, windows.WTS_REMOTE_DISCONNECT,
					windows.WTS_SESSION_LOGON, windows.WTS_SESSION_LOGOFF:
					browserhost.SessionChanged()
				case windows.WTS_SESSION_UNLOCK, windows.WTS_SESSION_TERMINATE:
					// Recheck the desktop once the interactive transition finishes.
				default:
					continue
				}
				// Only a wake-up crosses into the console. Coalesce transitions
				// without ever blocking the service control handler.
				select {
				case desktop <- struct{}{}:
				default:
				}
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				code := <-done
				m.exitCode = code
				return false, uint32(code)
			default:
				// ignore pause/continue and unknown
			}
		case code := <-done:
			m.exitCode = code
			return false, uint32(code)
		}
	}
}

// serviceRunArgs drops the executable, optional -windows-service pair, and
// the leading "run" verb, leaving the flags for cmdRunWithStop.
func serviceRunArgs(argv []string) []string {
	args := argv
	if len(args) > 0 {
		args = args[1:] // drop exe
	}
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "-windows-service" {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		out = append(out, args[i])
	}
	if len(out) >= 1 && out[0] == "run" {
		return out[1:]
	}
	return out
}

func cmdService(args []string) int {
	return cmdServiceIO(args, os.Stdout, os.Stderr)
}

func cmdServiceIO(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		serviceUsage(stderr)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		serviceUsage(stdout)
		return 0
	case "setup-info":
		if len(args) != 1 {
			return 2
		}
		return writeSetupInfo(stdout)
	case "setup-image":
		return sealSetupImage(args[1:])
	case "setup-public-ip", "setup-reach":
		if len(args) != 1 {
			return 2
		}
		return writeSetupPublicIP(stdout, args[0] == "setup-reach")
	case "check":
		return serviceCheck(args[1:], stdout, stderr)
	case "ready":
		return serviceReady(args[1:], stdout, stderr)
	case "install":
		return serviceInstall(args[1:], stdout, stderr)
	case "uninstall":
		return serviceUninstall(args[1:], stdout, stderr)
	case "start":
		return serviceStart(args[1:], stdout, stderr)
	case "stop":
		return serviceStop(args[1:], stdout, stderr)
	case "status":
		return serviceStatus(args[1:], stdout, stderr)
	case "reseal":
		return serviceReseal(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown service command %q\n", args[0])
		serviceUsage(stderr)
		return 2
	}
}

func serviceUsage(w io.Writer) {
	fmt.Fprintf(w, `lazywolf service — install LazyWolf as a Windows service (LocalSystem)

Usage:
  lazywolf service check [-name LazyWolf] [-target <absolute exe path>]
      Read-only installer check: 0 absent, 10 matching and stopped,
      11 matching but active, 12 different owner. Other codes are errors.
  lazywolf service ready [-name LazyWolf] [-console 127.0.0.1:7660]
      Read-only check: 0 only if this service owns the console listener.
  lazywolf service install [-name LazyWolf] [-display "LazyWolf"] [-data <dir>]
                           [-console 127.0.0.1:7660] [-allow-lan] [-console-host name[,name]]
                           [-wg-listen 0.0.0.0] [-dns <ip[:port]>] [-start]
      Register an automatic LocalSystem service. Existing secrets.dpapi and
      console-tls.key.dpapi in -data are re-sealed with machine-scope DPAPI
      (backed up first) so LocalSystem can open them. Does not regenerate keys.
  lazywolf service uninstall [-name LazyWolf]
      Stop and delete only this executable's own service. Data is kept.
  lazywolf service start [-name LazyWolf] [-data <dir>] [-console <expected address>]
      Reseal machine-scope DPAPI from -data (or ImagePath -data), then start
      and wait for readiness. -console checks the registered address only.
  lazywolf service stop|status [-name LazyWolf]
  lazywolf service reseal -data <dir>
      Only re-seal secrets for LocalSystem; does not touch the service.

The service ImagePath runs: lazywolf.exe run <flags...>
No cmd.exe wrapper and no visible console window.
`)
}

func serviceInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", defaultServiceName, "Windows service name")
	display := fs.String("display", "LazyWolf", "service display name")
	dataFlag := fs.String("data", "", dataFlagHelp)
	addr := fs.String("console", "127.0.0.1:7660", "console listen address")
	allowLAN := fs.Bool("allow-lan", false, "allow a non-loopback console address")
	consoleHost := fs.String("console-host", "", "extra host names (comma-separated)")
	wgListen := fs.String("wg-listen", "0.0.0.0", "WireGuard UDP bind address")
	dnsFlag := fs.String("dns", "", "upstream DNS ip or ip:port")
	doStart := fs.Bool("start", false, "start the service after installing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !validServiceName(*name) || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "invalid service name or arguments")
		return 2
	}
	exe, err := os.Executable()
	if err != nil || !serviceImageIsLocal(exe) {
		fmt.Fprintln(stderr, "invalid service executable")
		return 1
	}
	m, err := mgr.Connect()
	if err != nil {
		fmt.Fprintf(stderr, "service control manager: %v (need Administrator)\n", err)
		return 1
	}
	defer m.Disconnect()
	// Only a confirmed absent registration permits any writes, including
	// directory creation and machine-scope resealing. CreateService itself
	// remains exclusive in case another installer wins the race.
	if s, err := m.OpenService(*name); err == nil {
		s.Close()
		fmt.Fprintln(stderr, "service already registered; existing installation left unchanged")
		return 1
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		fmt.Fprintf(stderr, "check service: %v\n", err)
		return 1
	}
	dataDir, err := paths.Resolve(*dataFlag)
	if err != nil {
		fmt.Fprintf(stderr, "data: %v\n", err)
		return 2
	}
	if err := paths.Ensure(dataDir); err != nil {
		fmt.Fprintf(stderr, "data: %v\n", err)
		return 1
	}
	if err := resealDataForService(dataDir, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	runArgs := []string{"-windows-service", *name, "run", "-console", *addr, "-data", dataDir, "-wg-listen", *wgListen}
	if *allowLAN {
		runArgs = append(runArgs, "-allow-lan")
	}
	if h := strings.TrimSpace(*consoleHost); h != "" {
		runArgs = append(runArgs, "-console-host", h)
	}
	if d := strings.TrimSpace(*dnsFlag); d != "" {
		runArgs = append(runArgs, "-dns", d)
	}
	cfg := mgr.Config{
		DisplayName:      *display,
		Description:      "LazyWolf console and WireGuard engine",
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "", // LocalSystem
	}
	s, err := m.CreateService(*name, exe, cfg, runArgs...)
	if err != nil {
		fmt.Fprintf(stderr, "create service: %v\n", err)
		return 1
	}
	defer s.Close()
	fmt.Fprintf(stdout, "installed service %s (LocalSystem, automatic)\n", *name)
	fmt.Fprintf(stdout, "  exe: %s\n", exe)
	fmt.Fprintf(stdout, "  data: %s\n", dataDir)
	if *doStart {
		if err := startServerService(s, *name, exe, *addr, waitServerChange(s), checkRunningConsole); err != nil {
			fmt.Fprintf(stderr, "service installed but start failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "started service %s\n", *name)
	}
	return 0
}

func resealDataForService(dataDir string, stdout, stderr io.Writer) error {
	if err := store.ResealMachine(dataDir); err != nil {
		return err
	}
	if err := tlscert.ResealMachine(dataDir); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "data ready for LocalSystem (machine-scope DPAPI) in %s\n", dataDir)
	return nil
}

func serviceReseal(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service reseal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataFlag := fs.String("data", "", dataFlagHelp)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dataDir, err := paths.Resolve(*dataFlag)
	if err != nil {
		fmt.Fprintf(stderr, "data: %v\n", err)
		return 2
	}
	if err := resealDataForService(dataDir, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	return 0
}

func serviceUninstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", defaultServiceName, "Windows service name")
	if err := fs.Parse(args); err != nil || !validServiceName(*name) || fs.NArg() != 0 {
		return 2
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(stderr, "cannot identify current executable")
		return 1
	}
	s, err := openServerService(*name, windows.SERVICE_STOP|windows.DELETE)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "open service: %v\n", err)
		return 1
	}
	defer s.Close()
	if err := removeServerService(s, *name, exe, holdServerProcess, waitServerChange(s)); err != nil {
		fmt.Fprintf(stderr, "uninstall service: %v\n", err)
		return serviceFailureCode(err)
	}
	fmt.Fprintf(stdout, "uninstalled service %s (data directory kept)\n", *name)
	return 0
}

func serviceStart(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service start", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", defaultServiceName, "Windows service name")
	dataFlag := fs.String("data", "", "data directory to reseal before start (default: parse from service ImagePath)")
	addr := fs.String("console", "", "expected console address (does not change the registration)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	s, cfg, err := openOwnedServer(*name, windows.SERVICE_START)
	if err != nil {
		fmt.Fprintf(stderr, "open service: %v\n", err)
		return serviceFailureCode(err)
	}
	defer s.Close()
	exe, err := os.Executable()
	if err != nil {
		return 1
	}
	registered := serverConsoleAddress(cfg.BinaryPathName)
	if *addr != "" && registered != *addr {
		fmt.Fprintln(stderr, "registered console address does not match")
		return 1
	}
	st, err := s.Query()
	if err != nil || st.State != svc.Stopped || st.ProcessId != 0 {
		fmt.Fprintln(stderr, "service must be stopped before preparing its data")
		return 1
	}
	dataDir := strings.TrimSpace(*dataFlag)
	if dataDir == "" {
		dataDir = dataDirFromImagePath(cfg.BinaryPathName)
	}
	if dataDir != "" {
		resolved, err := paths.Resolve(dataDir)
		if err != nil {
			fmt.Fprintf(stderr, "data: %v\n", err)
			return 2
		}
		if err := resealDataForService(resolved, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
	}
	if err := startServerService(s, *name, exe, registered, waitServerChange(s), checkRunningConsole); err != nil {
		fmt.Fprintf(stderr, "start: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "started service %s\n", *name)
	return 0
}

func dataDirFromImagePath(imagePath string) string {
	fields, err := windows.DecomposeCommandLine(imagePath)
	if err != nil {
		return ""
	}
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if f == "-data" && i+1 < len(fields) {
			return fields[i+1]
		}
		if strings.HasPrefix(f, "-data=") {
			return strings.TrimPrefix(f, "-data=")
		}
	}
	return ""
}

func serviceStop(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service stop", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", defaultServiceName, "Windows service name")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	s, _, err := openOwnedServer(*name, windows.SERVICE_STOP)
	if err != nil {
		fmt.Fprintf(stderr, "open service: %v\n", err)
		return serviceFailureCode(err)
	}
	defer s.Close()
	exe, err := os.Executable()
	if err != nil {
		return 1
	}
	st, err := s.Query()
	if err != nil || st.State != svc.Running || confirmServerProcess(st, exe, serverProcessImage) != nil {
		fmt.Fprintln(stderr, "cannot verify running service")
		return 1
	}
	if _, err := s.Control(svc.Stop); err != nil {
		fmt.Fprintf(stderr, "stop: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "stop requested for service %s\n", *name)
	return 0
}

func serviceStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", defaultServiceName, "Windows service name")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	s, cfg, err := openOwnedServer(*name, 0)
	if err != nil {
		fmt.Fprintf(stderr, "open service: %v\n", err)
		return serviceFailureCode(err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		fmt.Fprintf(stderr, "query: %v\n", err)
		return 1
	}
	account := cfg.ServiceStartName
	if account == "" {
		account = "LocalSystem"
	}
	fmt.Fprintf(stdout, "service %s: state=%s start=%s account=%s\n", *name, svcStateName(st.State), startTypeName(cfg.StartType), account)
	fmt.Fprintf(stdout, "  path: %s\n", cfg.BinaryPathName)
	return 0
}

func svcStateName(s svc.State) string {
	switch s {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start-pending"
	case svc.StopPending:
		return "stop-pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue-pending"
	case svc.PausePending:
		return "pause-pending"
	case svc.Paused:
		return "paused"
	default:
		return fmt.Sprintf("%d", s)
	}
}

func startTypeName(t uint32) string {
	switch t {
	case mgr.StartAutomatic:
		return "automatic"
	case mgr.StartManual:
		return "manual"
	case mgr.StartDisabled:
		return "disabled"
	default:
		return fmt.Sprintf("%d", t)
	}
}

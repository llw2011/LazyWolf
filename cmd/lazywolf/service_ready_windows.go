//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func serverConsoleAddress(command string) string {
	args, err := windows.DecomposeCommandLine(command)
	if err != nil {
		return ""
	}
	addr := "127.0.0.1:7660"
	args = serviceRunArgs(args)
	for i, arg := range args {
		if arg == "-console" {
			if i+1 == len(args) {
				return ""
			}
			addr = args[i+1]
		} else if v, ok := strings.CutPrefix(arg, "-console="); ok {
			addr = v
		}
	}
	return addr
}

// Do not use a successful TCP connection or HTTP response as proof: an
// unrelated process may already be listening on the requested endpoint.
func ownsConsole(addr string, pid uint32, tables portTables) bool {
	target, port, err := consoleBindTarget(addr)
	if err != nil || pid == 0 {
		return false
	}
	found := false
	for _, table := range []listenerTable{tables.tcp4, tables.tcp6} {
		if table.err != nil {
			return false
		}
		for _, row := range table.rows {
			if port != 0 && row.port != port || !target.matches(row.addr) {
				continue
			}
			if row.pid != pid {
				if port != 0 {
					return false
				}
				continue
			}
			if row.addr.IsUnspecified() {
				found = found || target.any4 && row.addr.Is4() || target.any6 && row.addr.Is6()
			} else {
				found = true
			}
		}
	}
	return found
}

func checkRunningConsole(st svc.Status, exe, addr string) error {
	if err := confirmServerProcess(st, exe, serverProcessImage); err != nil {
		return err
	}
	if !ownsConsole(addr, st.ProcessId, queryListenerTables()) {
		return errors.New("cannot confirm console listener ownership")
	}
	return nil
}

type startableServer interface {
	serverRegistration
	Start(...string) error
}

// StartService returns as soon as SCM dispatches the request. A new
// registration must not be reported as working until the application signals
// readiness and its actual listener belongs to that same process.
func startServerService(s startableServer, name, exe, addr string, watch watchServer, verify func(svc.Status, string, string) error) error {
	sent := false
	return watch(func() (bool, error) {
		st, err := ownedServerState(s, name, exe)
		if err != nil {
			return false, err
		}
		if !sent {
			if st.State != svc.Stopped || st.ProcessId != 0 {
				return false, errors.New("service must be stopped before start")
			}
			if err = s.Start(); err != nil {
				return false, err
			}
			sent = true
			st, err = ownedServerState(s, name, exe)
			if err != nil {
				return false, err
			}
		}
		switch st.State {
		case svc.StartPending:
			return false, nil
		case svc.Running:
			return true, verify(st, exe, addr)
		default:
			return false, fmt.Errorf("service not ready (state %d, Windows exit %d, service exit %d)", st.State, st.Win32ExitCode, st.ServiceSpecificExitCode)
		}
	})
}

func serviceReady(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service ready", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", defaultServiceName, "Windows service name")
	addr := fs.String("console", "127.0.0.1:7660", "expected console address")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || !validServiceName(*name) {
		return 2
	}
	s, cfg, err := openOwnedServer(*name, 0)
	if err != nil {
		fmt.Fprintf(stderr, "open service: %v\n", err)
		return serviceFailureCode(err)
	}
	defer s.Close()
	exe, err := os.Executable()
	if err != nil || serverConsoleAddress(cfg.BinaryPathName) != *addr {
		return 1
	}
	st, err := s.Query()
	if err != nil || st.State != svc.Running || checkRunningConsole(st, exe, *addr) != nil {
		return 1
	}
	fmt.Fprintln(stdout, "ready")
	return 0
}

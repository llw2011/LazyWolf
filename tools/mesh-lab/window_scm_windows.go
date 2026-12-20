//go:build meshlab && windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/console"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/homebrowser/browserhost"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
	"lazywolf/internal/wininstall"
)

const (
	windowServiceName = "LazyWolfWindowTest"
	windowUSB         = "127.0.0.1:17868"
	withdraw          = svc.Cmd(128)
)

// Process dispatch precedes parsing, reading stdin and the regular lab timeout.
// This binary never installs a service or shares the production service path.
func windowEntry(args []string) (int, bool) {
	if code, handled := browserhost.TryWorker(args); handled {
		return code, true
	}
	if len(args) == 1 && args[0] == "-window-site" {
		return runWindowSite(), true
	}
	if len(args) != 1 || args[0] != "-window-scm" {
		return 0, false
	}
	if svc.Run(windowServiceName, windowService{}) != nil {
		return 1, true
	}
	return 0, true
}

type windowService struct{}

type workerEvents struct{ events *log.Logger }

// Admit only fixed worker breadcrumbs, not arbitrary package logs, error
// messages, paths, request data or the values of any command-line flags.
var stageLine = regexp.MustCompile(`^window worker: [a-zA-Z ]{1,64}(, code [0-9]{1,10})?$`)

func (out workerEvents) Write(line []byte) (int, error) {
	if msg := bytes.TrimSuffix(line, []byte("\n")); stageLine.Match(msg) {
		out.events.Print(string(msg))
	}
	return len(line), nil
}

func (windowService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 15000}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	exe, exeErr := os.Executable()
	dir := filepath.Join(base, windowServiceName)
	if err != nil || exeErr != nil || !strings.EqualFold(exe, filepath.Join(dir, "lazywolf.exe")) ||
		wininstall.CheckObjectLinks(base, true, true, 1) != nil ||
		wininstall.CheckObjectLinks(dir, true, true, 1) != nil ||
		wininstall.CheckObjectLinks(exe, false, false, 1) != nil {
		return true, 1
	}

	// Never reuse a previous run, follow a junction, or touch an existing store.
	run := filepath.Join(dir, "run")
	if os.Mkdir(run, 0700) != nil || paths.Restrict(run) != nil {
		return true, 2
	}
	root, err := os.OpenRoot(run)
	if err != nil {
		return true, 3
	}
	defer root.Close()
	file, err := root.OpenFile("events.log", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return true, 4
	}
	defer file.Close()
	events := log.New(file, "", log.Ltime|log.Lmicroseconds|log.LUTC)
	log.SetFlags(0)
	log.SetOutput(workerEvents{events})
	defer log.SetOutput(io.Discard)
	browserhost.EnableServiceWorker()
	events.Print("service starting")
	code := serveWindow(root, events, requests, status)
	events.Printf("service stopped code=%d", code)
	return code != 0, code
}

func serveWindow(root *os.Root, events *log.Logger, requests <-chan svc.ChangeRequest, status chan<- svc.Status) uint32 {
	ln, err := net.Listen("tcp4", windowUSB)
	if err != nil {
		return 5
	}
	defer ln.Close()
	if root.Mkdir("state", 0700) != nil {
		return 6
	}
	defer func() {
		if root.RemoveAll("state") != nil {
			events.Print("isolated state cleanup required")
		} else {
			events.Print("isolated state removed")
		}
	}()
	dir := filepath.Join(root.Name(), "state")
	st, err := store.Open(dir)
	if err != nil {
		return 7
	}
	defer st.Close()
	set := st.Settings()
	set.ConnectPath = store.ConnectPathEnhanced
	set.Endpoint = "127.0.0.1:51888"
	set.RelayMode, set.RelayListen = "off", ""
	if st.UpdateSettings(set) != nil {
		return 8
	}
	d, err := st.AddDeviceForPurpose("USB phone", devicecatalog.PurposeHome)
	if err != nil {
		return 9
	}
	site, err := startWindowSite(events)
	if err != nil {
		return 10
	}
	defer site.close()
	window, err := st.AddService(store.Service{
		Name: "家里的书架", Kind: store.KindDynamicBrowser, Proto: store.TCP, Port: 80,
		TargetHost: "127.0.0.1", TargetPort: site.port,
	})
	if err != nil || len(st.Grants()) != 0 {
		return 11
	}
	// The invitation has no platform information. Share exactly once with
	// this lab phone after enrollment and authenticated capability discovery.
	// Reconnecting after the withdrawal test must never restore access.
	var initialGrant sync.Once
	st.OnBrowserCapability(func(id string, level devicecatalog.BrowserLevel) {
		if id == d.ID && level >= devicecatalog.DynamicWindows {
			initialGrant.Do(func() {
				if st.AddGrant(d.ID, window.ID) != nil {
					events.Print("initial window grant failed")
					return
				}
				events.Print("window granted")
			})
		}
	})
	hosts := []string{windowUSB}
	cert, err := tlscert.Ensure(dir, hosts, time.Now())
	if err != nil {
		return 12
	}
	consoleServer, err := console.New(console.Config{Store: st, Hosts: hosts, TLS: true, Logf: func(string, ...any) {}})
	if err != nil {
		return 13
	}
	defer consoleServer.Close()
	handler := consoleServer.Handler()
	admin, err := labAdmin(windowUSB, handler)
	if err != nil {
		return 14
	}

	secret := make([]byte, 32)
	rand.Read(secret)
	token := base64.RawURLEncoding.EncodeToString(secret)
	clear(secret)
	claimPath := claimuri.ClaimPath + token
	invite, err := claimuri.Build("https://"+windowUSB+claimPath, cert.Pin.String())
	if err != nil {
		return 15
	}
	if _, err := st.CreateClaim(d.ID, store.ClaimLink, store.HashClaimToken(token), "127.0.0.1"); err != nil {
		return 16
	}
	// Make the one-use invitation appear atomically to an elevated operator.
	defer root.Remove("invite.tmp")
	defer root.Remove("invite.txt")
	if root.WriteFile("invite.tmp", []byte(invite), 0600) != nil || root.Rename("invite.tmp", "invite.txt") != nil {
		return 17
	}

	var sessions sync.WaitGroup
	serve := func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != windowUSB || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		get := r.Method == http.MethodGet
		switch r.URL.Path {
		case claimPath:
			if get || r.Method == http.MethodPost && r.Header.Get("Accept") == "application/json" {
				handler.ServeHTTP(w, r)
				if !get {
					state, e := st.Device(d.ID)
					if e == nil && state.Status == store.StatusActive {
						root.Remove("invite.txt")
						events.Print("device enrolled")
					}
				}
				return
			}
		case devicecatalog.Path, devicecatalog.StreamPath, devicecatalog.WindowPath:
			if get {
				sessions.Add(1)
				defer sessions.Done()
				if r.URL.Path == devicecatalog.WindowPath {
					events.Print("window requested")
					defer events.Printf("window ended")
				} else {
					events.Print("catalog requested")
				}
				handler.ServeHTTP(w, r)
				return
			}
		}
		http.NotFound(w, r)
	}
	server := http.Server{
		Handler: http.HandlerFunc(serve), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 12 * time.Second, WriteTimeout: 20 * time.Second,
		MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0),
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		server.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert.Cert}, MinVersion: tls.VersionTLS12}))
	}()
	defer func() {
		status <- svc.Status{State: svc.StopPending, WaitHint: 20000}
		consoleServer.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if server.Shutdown(ctx) != nil {
			server.Close()
		}
		// HTTP shutdown doesn't wait for the upgraded window or feed.
		sessions.Wait()
		if st.RevokeDevice(d.ID) == nil {
			events.Print("device revoked")
		}
	}()
	events.Printf("service ready, renderer=%t", browserhost.Available())
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	stop := time.NewTimer(20 * time.Minute)
	defer stop.Stop()
	for {
		select {
		case <-exited:
			events.Print("listener stopped unexpectedly")
			return 18
		case <-stop.C:
			events.Print("time limit")
			return 0
		case change, ok := <-requests:
			if !ok {
				return 0
			}
			switch change.Cmd {
			case svc.Interrogate:
				status <- change.CurrentStatus
			case svc.Stop, svc.Shutdown:
				events.Print("stop requested")
				return 0
			case withdraw:
				initialGrant.Do(func() {}) // also cancel an invitation not yet claimed
				if len(st.Grants()) == 0 {
					events.Print("grant already removed")
					continue
				}
				if admin("DELETE", "/api/grants/"+d.ID+"/"+window.ID, nil) != http.StatusNoContent || len(st.Grants()) != 0 {
					events.Print("grant removal failed")
					return 19
				}
				events.Printf("grant removed, cross-origin hits=%d", site.cross.Load())
			}
		}
	}
}

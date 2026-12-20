//go:build windows

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/relaycheck"
)

const (
	reachServiceName = "LazyWolfReach"
	reachListenAddr  = "127.0.0.1:18446"
)

// This website-only worker never enters the home server startup path.
func runReachService() int {
	if len(os.Args) != 3 || os.Args[1] != "service" || os.Args[2] != "run-reach" {
		return 2
	}
	if service, err := svc.IsWindowsService(); err != nil || !service {
		return 1
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !u.User.Sid.IsWellKnown(windows.WinLocalServiceSid) {
		return 1
	}
	freeConsole()
	if err := svc.Run(reachServiceName, reachService{}); err != nil {
		return 1
	}
	return 0
}

type reachService struct{}

func (reachService) Execute(args []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending, WaitHint: 5000}
	if len(args) != 1 || !strings.EqualFold(args[0], reachServiceName) {
		return true, 1
	}
	lc := net.ListenConfig{Control: relaycheck.ExclusiveSocket}
	ln, err := lc.Listen(context.Background(), "tcp4", reachListenAddr)
	if err != nil {
		return true, 2
	}
	return serveReachWorker(ln, relaycheck.NewHandler(), requests, changes)
}

func serveReachWorker(ln net.Listener, handler http.Handler, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: time.Second,
		ReadTimeout:       2 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    4096,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	changes <- running
	for {
		select {
		case <-done:
			return true, 3
		case r, ok := <-requests:
			if !ok || r.Cmd == svc.Stop || r.Cmd == svc.Shutdown {
				changes <- svc.Status{State: svc.StopPending, WaitHint: 6000}
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				defer cancel()
				if server.Shutdown(ctx) != nil {
					return true, 4
				}
				if err := <-done; !errors.Is(err, http.ErrServerClosed) {
					return true, 3
				}
				return false, 0
			}
			if r.Cmd == svc.Interrogate {
				changes <- running
			}
		}
	}
}

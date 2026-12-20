//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/relaycheck"
)

func TestReachServiceRejectsStartupOverrides(t *testing.T) {
	for _, args := range [][]string{nil, {"LazyWolf"}, {reachServiceName, "extra"}} {
		changes := make(chan svc.Status, 1)
		if specific, code := (reachService{}).Execute(args, nil, changes); !specific || code != 1 {
			t.Fatal("unexpected service startup arguments accepted")
		}
		if (<-changes).State != svc.StartPending {
			t.Fatal("invalid initial status")
		}
	}
}

func TestReachServiceDrainsCheck(t *testing.T) {
	for _, cmd := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		t.Run(fmt.Sprint(cmd), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			lc := net.ListenConfig{Control: relaycheck.ExclusiveSocket}
			ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			requests := make(chan svc.ChangeRequest, 2)
			defer close(requests)
			changes := make(chan svc.Status, 3)
			started := make(chan struct{})
			finish := make(chan struct{})
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(started)
				select {
				case <-finish:
					w.WriteHeader(http.StatusNoContent)
				case <-r.Context().Done():
				case <-ctx.Done():
				}
			})
			done := make(chan bool, 1)
			go func() {
				specific, code := serveReachWorker(ln, handler, requests, changes)
				done <- !specific && code == 0
			}()
			expect := func(state svc.State) {
				t.Helper()
				select {
				case s := <-changes:
					if s.State != state || state == svc.Running && s.Accepts != svc.AcceptStop|svc.AcceptShutdown {
						t.Fatalf("unexpected status %+v", s)
					}
				case <-ctx.Done():
					t.Fatalf("timeout waiting for status %d", state)
				}
			}
			expect(svc.Running)
			requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
			expect(svc.Running)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ln.Addr().String()+"/check", nil)
			if err != nil {
				t.Fatal(err)
			}
			reply := make(chan int, 1)
			go func() {
				tr := &http.Transport{DisableKeepAlives: true}
				resp, err := tr.RoundTrip(req)
				if err != nil {
					reply <- 0
					return
				}
				resp.Body.Close()
				reply <- resp.StatusCode
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("worker did not accept loopback request")
			}
			requests <- svc.ChangeRequest{Cmd: cmd}
			expect(svc.StopPending)
			close(finish)
			if <-reply != http.StatusNoContent {
				t.Fatal("worker interrupted in-flight check")
			}
			select {
			case ok := <-done:
				if !ok {
					t.Fatal("unexpected worker failure")
				}
			case <-ctx.Done():
				t.Fatal("worker did not stop")
			}
		})
	}
}

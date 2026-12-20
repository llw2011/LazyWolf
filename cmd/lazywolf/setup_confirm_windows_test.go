//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"
)

func TestSetupConfirmationPipe(t *testing.T) {
	for _, tc := range []struct{ decision, want string }{{"Go", ""}, {"Stop", "cancelled"}, {"Close", "cancelled"}} {
		t.Run(tc.decision, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			r, w := io.Pipe()
			defer r.Close()
			done := make(chan string, 1)
			go func() {
				defer w.Close()
				done <- setupReachReady(ctx, bufio.NewWriter(w), func(context.Context) string {
					return "block"
				}, waitForSetupConfirmation)
			}()
			line, err := bufio.NewReader(r).ReadString('\n')
			if err != nil || !strings.HasPrefix(line, "LWREADY:") || !strings.HasSuffix(line, "\r\n") {
				t.Fatal("handshake missing")
			}
			id := strings.TrimSuffix(strings.TrimPrefix(line, "LWREADY:"), "\r\n")
			if _, err := hex.DecodeString(id); len(id) != 32 || id != strings.ToLower(id) || err != nil {
				t.Fatal("invalid event name")
			}
			if tc.decision == "Close" {
				cancel()
			} else {
				n, _ := windows.UTF16PtrFromString(`Local\LazyWolfReach-` + tc.decision + "-" + id)
				h, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, n)
				if err != nil {
					t.Fatal("cannot open acknowledgement event")
				}
				err = windows.SetEvent(h)
				windows.CloseHandle(h)
				if err != nil {
					t.Fatal("cannot signal")
				}
			}
			if got := <-done; got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
			for _, d := range []string{"Go", "Stop"} {
				n, _ := windows.UTF16PtrFromString(setupSignalName(d, id))
				if h, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, n); err == nil {
					windows.CloseHandle(h)
					t.Fatal("event left open")
				}
			}
		})
	}
}

func TestSetupFirewallDecision(t *testing.T) {
	for _, tc := range []struct {
		state, decision, want string
		prompts               int
	}{
		{"allow", "", "", 0}, {"off", "", "", 0},
		{"block", "", "", 1}, {"unknown", "", "", 1}, {"", "", "", 1},
		{"block", "cancelled", "cancelled", 1}, {"unknown", "cancelled", "cancelled", 1},
		{"block", "expired", "expired", 1}, {"unknown", "expired", "expired", 1},
		{"block", "unknown", "unknown", 1}, {"unknown", "unknown", "unknown", 1},
	} {
		reads, asks := 0, 0
		got := setupReachReady(t.Context(), io.Discard, func(context.Context) string {
			reads++
			return tc.state
		}, func(context.Context, io.Writer) string { asks++; return tc.decision })
		if got != tc.want || reads != 1 || asks != tc.prompts {
			t.Errorf("%+v: got %q, reads %d, prompts %d", tc, got, reads, asks)
		}
	}
}

func TestSetupInterruptedDuringFirewallQuery(t *testing.T) {
	for _, tc := range []struct{ state, want string }{
		{"block", "cancelled"}, {"unknown", "expired"}, {"allow", "cancelled"}, {"off", "expired"},
	} {
		t.Run(tc.state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				got := setupReachReady(ctx, io.Discard, func(ctx context.Context) string {
					if tc.want == "cancelled" {
						cancel()
					}
					<-ctx.Done()
					return tc.state
				}, func(context.Context, io.Writer) string {
					t.Fatal("requested confirmation after the query outlived its context")
					return ""
				})
				if got != tc.want {
					t.Errorf("got %q want %q", got, tc.want)
				}
			})
		})
	}
}

func TestSetupLateConfirmation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got := setupReachReady(ctx, io.Discard, func(context.Context) string {
		return "block"
	}, func(context.Context, io.Writer) string {
		cancel()
		return "" // A late confirmation must not start the callback.
	})
	if got != "cancelled" {
		t.Errorf("late confirmation returned %q", got)
	}
}

func TestSetupCancelledBeforeConfirmation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var output strings.Builder
	got := setupReachReady(ctx, &output, func(context.Context) string {
		t.Fatal("started a firewall query after cancellation")
		return "unknown"
	}, waitForSetupConfirmation)
	if got != "cancelled" || output.Len() != 0 {
		t.Error("cancelled check must not emit READY")
	}
	if got := waitForSetupConfirmation(ctx, &output); got != "cancelled" || output.Len() != 0 {
		t.Error("cancelled handshake must not emit READY")
	}
}

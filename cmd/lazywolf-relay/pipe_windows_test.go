//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func testPanelFixture(t *testing.T, handle func(string) (panelState, error)) (string, func()) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Never open the service's real pipe. Use the current user to exercise
	// actual I/O without requesting elevation or installing anything.
	name := panelPipeName + ".test." + rand.Text()
	dacl := "D:P(A;;GA;;;" + user.User.Sid.String() + ")"
	stop, err := listenRelayPanel(t.Context(), name, dacl, handle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	if other, err := listenRelayPanel(t.Context(), name, dacl, handle); err == nil {
		other()
		t.Fatal("another listener claimed the same pipe")
	}
	return name, stop
}

func TestPanelPipeActions(t *testing.T) {
	raw := make([]byte, 64)
	rand.Read(raw)
	code := "LW1-" + base64.RawURLEncoding.EncodeToString(append(raw, "127.0.0.1:39743"...))
	name, _ := testPanelFixture(t, func(action string) (panelState, error) {
		state := panelState{Address: "127.0.0.1:39744"}
		if action == "INVITE" || action == "ROTATE" {
			state.Code = code
			state.Expires = time.Now().Add(time.Minute).Unix()
		}
		return state, nil
	})
	for _, action := range []string{"STATUS", "INVITE", "CANCEL", "ROTATE", "REVOKE", "STATUS"} {
		h, err := openPanelPipe(name)
		if err != nil {
			t.Fatal(err)
		}
		if panelServerMatches(h, windows.GetCurrentProcessId()+1) {
			windows.CloseHandle(h)
			t.Fatal("accepted a different process")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		state, err := exchangePanel(ctx, h, action)
		windows.CloseHandle(h)
		cancel()
		if err != nil || state.Address != "127.0.0.1:39744" {
			t.Fatalf("unexpected response to %s", action)
		}
		if action == "INVITE" || action == "ROTATE" {
			if state.Code != code || state.Expires <= 0 {
				t.Fatal("missing invitation")
			}
			if strings.Contains(fmt.Sprintf("%v %+v %#v", state, state, state), code) {
				t.Fatal("credential in status string")
			}
		} else if state.Code != "" {
			t.Fatal("code leaked across commands")
		}
	}
}

func TestPanelPipeRejectsMalformedOrSensitiveReplies(t *testing.T) {
	var calls atomic.Int32
	name, _ := testPanelFixture(t, func(action string) (panelState, error) {
		calls.Add(1)
		if action == "CANCEL" {
			return panelState{}, errors.New("secret-error")
		}
		return panelState{Address: "127.0.0.1:39744", Code: "secret-not-an-invite"}, nil
	})
	for _, action := range []string{"STATUS", "CANCEL", "INVITE"} {
		h, err := openPanelPipe(name)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		state, err := exchangePanel(ctx, h, action)
		windows.CloseHandle(h)
		cancel()
		if !errors.Is(err, errPanelPipe) || state != (panelState{}) {
			t.Fatal("unsafe reply accepted")
		}
	}
	for _, action := range []string{"STOP", "REVOKE\n", "INVITE\x00", "STATUSSTATUS"} {
		h, err := openPanelPipe(name)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		_, err = panelIO(ctx, h, []byte(action), true)
		if err == nil {
			_, err = panelIO(ctx, h, make([]byte, 512), false)
		}
		windows.CloseHandle(h)
		cancel()
		if err == nil {
			t.Fatal("unexpected reply to unsupported command")
		}
	}
	if calls.Load() != 3 {
		t.Fatal("unsupported command reached service")
	}
}

func TestPanelPipeCancelsIdleRequests(t *testing.T) {
	for _, connect := range []bool{false, true} {
		name, stop := testPanelFixture(t, func(string) (panelState, error) { return panelState{}, nil })
		if connect {
			h, err := openPanelPipe(name)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(h)
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			_, err = panelIO(ctx, h, make([]byte, 8), false)
			cancel()
			if err == nil {
				t.Fatal("idle request returned a result")
			}
		}
		stopped := make(chan struct{})
		go func() { stop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("shutdown blocked")
		}
	}
}

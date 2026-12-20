//go:build windows

package rolemaintenance

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Registration and cancellation only. Never install or start a service.
func TestWatchRolesNative(t *testing.T) {
	if os.Getenv("LAZYWOLF_TEST_LOCAL_SCM") != "1" {
		t.Skip("local SCM subscription check not requested")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	count := 0
	err := Watch(ctx, func() {
		count++
		cancel()
	})
	if !errors.Is(err, context.Canceled) || count != 1 {
		t.Fatalf("initial notifications %d, stop result %v", count, err)
	}
}

// Synthesize SCM notifications without touching any installed service.
func TestWatchRolesRebindAndCoalesce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var cookie uintptr
	var changes, db, host, relay, live int
	subscribe := func(role Role, id uintptr) (func(), error) {
		switch role {
		case "":
			cookie = id
			db++
			signalRoles(id, true) // the database callback may be immediate
		case Host:
			if id != cookie || live != 1 {
				t.Fatalf("stale subscriptions during rebind: %d", live)
			}
			host++
			if host == 3 {
				return nil, windows.ERROR_SERVICE_MARKED_FOR_DELETE
			}
			signalRoles(id, false) // current status on subscribe
		case Relay:
			relay++
			if relay == 1 {
				return nil, windows.ERROR_SERVICE_DOES_NOT_EXIST
			}
		default:
			t.Fatal("unexpected service")
		}
		live++
		return func() { live-- }, nil
	}
	err := watchRoles(ctx, func() {
		changes++
		switch changes {
		case 1:
			// The initial database notification is pending.
		case 2:
			if host != 2 || relay != 2 || live != 3 {
				t.Fatal("did not attach the newly installed relay")
			}
			for range 32 {
				signalRoles(cookie, false)
			}
		case 3:
			if host != 2 || relay != 2 {
				t.Fatal("ordinary notification triggered a new subscription")
			}
			signalRoles(cookie, true) // removal
		case 4:
			if host != 3 || relay != 3 || live != 2 {
				t.Fatal("service handle not released on deletion")
			}
			signalRoles(cookie, true) // reinstallation
		case 5:
			if host != 4 || relay != 4 || live != 3 {
				t.Fatal("did not attach replacement")
			}
			cancel()
		default:
			t.Fatal("unexpected refresh")
		}
	}, subscribe)
	if !errors.Is(err, context.Canceled) || changes != 5 || db != 1 || live != 0 {
		t.Fatalf("watch ended with %v, refreshes=%d database=%d live=%d", err, changes, db, live)
	}
	if _, found := roleWatches.Load(cookie); found {
		t.Fatal("leaked callback context")
	}
	signalRoles(cookie, true) // late notification must be harmless
}

func TestWatchRolesLimitedAccess(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	deny := func(Role, uintptr) (func(), error) { return nil, windows.ERROR_ACCESS_DENIED }
	if err := watchRoles(ctx, func() { t.Fatal("nothing subscribed") }, deny); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("lost registration error: %v", err)
	}
	var cookie uintptr
	var changes, released int
	err := watchRoles(ctx, func() {
		changes++
		if changes == 1 {
			signalRoles(cookie, false)
		} else {
			cancel()
		}
	}, func(role Role, id uintptr) (func(), error) {
		if role != Relay {
			return deny(role, id)
		}
		cookie = id
		return func() { released++ }, nil
	})
	if !errors.Is(err, context.Canceled) || changes != 2 || released != 1 {
		t.Fatalf("lost relay subscription: %v (%d, %d)", err, changes, released)
	}
}

func TestWatchRolesCancelIdle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- watchRoles(ctx, func() { ready <- struct{}{} }, func(role Role, id uintptr) (func(), error) {
			if role == "" {
				return func() {}, nil
			}
			return nil, windows.ERROR_SERVICE_DOES_NOT_EXIST
		})
	}()
	select {
	case <-ready:
		cancel()
	case <-time.After(5 * time.Second):
		t.Fatal("client-only installation was not observed")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop an idle watcher")
	}
	if err := Watch(ctx, func() { t.Fatal("started after cancellation") }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := Watch(context.Background(), nil); err == nil {
		t.Fatal("accepted nil callback")
	}
}

func TestWatchExitOpenFailure(t *testing.T) {
	try := func(e error) bool {
		return watchExit(context.Background(), 123, func(access uint32, inherit bool, pid uint32) (windows.Handle, error) {
			if access != windows.SYNCHRONIZE || inherit || pid != 123 {
				t.Fatal("unexpected process access")
			}
			return 0, e
		})
	}
	if WatchExit(context.Background(), 0) || try(windows.ERROR_ACCESS_DENIED) ||
		try(windows.ERROR_INVALID_HANDLE) || !try(windows.ERROR_INVALID_PARAMETER) {
		t.Fatal("only a missing process should trigger refresh")
	}
}

func TestWatchExitSignalAndCancel(t *testing.T) {
	for _, exit := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		process, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		opened := make(chan struct{})
		result := make(chan bool, 1)
		go func() {
			result <- watchExit(ctx, 123, func(uint32, bool, uint32) (windows.Handle, error) {
				close(opened)
				return process, nil // ownership passes to watchExit
			})
		}()
		select {
		case <-opened:
		case <-ctx.Done():
			cancel()
			t.Fatal("process watcher failed to start")
		}
		if exit {
			if err := windows.SetEvent(process); err != nil {
				cancel()
				t.Fatal(err)
			}
		} else {
			cancel()
		}
		select {
		case got := <-result:
			cancel()
			if got != exit {
				t.Fatalf("exit=%v, got %v", exit, got)
			}
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("process watcher failed to wake")
		}
	}
}

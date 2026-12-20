//go:build windows

package rolemaintenance

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/windows"
)

// SCM callbacks may run during registration. Give Windows an integer cookie,
// never a Go pointer, and keep the two callback slots for the process lifetime.
type roleEvents struct {
	refresh chan struct{}
	rebind  chan struct{}
}

var (
	roleWatchID     atomic.Uintptr
	roleWatches     sync.Map // uintptr -> roleEvents
	databaseChanged = windows.NewCallback(func(_ uint32, id uintptr) uintptr {
		return signalRoles(id, true)
	})
	serviceChanged = windows.NewCallback(func(mask uint32, id uintptr) uintptr {
		// A held service handle can delay deletion. Release it on the
		// worker, never from inside a callback that Unsubscribe waits for.
		return signalRoles(id, mask&windows.SERVICE_NOTIFY_DELETE_PENDING != 0)
	})
)

func signalRoles(id uintptr, rebind bool) uintptr {
	if value, ok := roleWatches.Load(id); ok {
		events := value.(roleEvents)
		c := events.refresh
		if rebind {
			c = events.rebind
		}
		select {
		case c <- struct{}{}:
		default: // The next snapshot already covers this invalidation.
		}
	}
	return 0
}

// Watch monitors local service lifecycle and configuration without starting
// services or requesting elevation. It blocks until cancellation or failure.
// changed should enqueue a fresh snapshot, not do the inspection inline.
func Watch(ctx context.Context, changed func()) error {
	return watchRoles(ctx, changed, subscribeRole)
}

func watchRoles(ctx context.Context, changed func(), subscribe func(Role, uintptr) (func(), error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if changed == nil {
		return errors.New("missing role callback")
	}
	id := roleWatchID.Add(1)
	events := roleEvents{make(chan struct{}, 1), make(chan struct{}, 1)}
	roleWatches.Store(id, events)
	defer roleWatches.Delete(id)

	// Subscribe to creation/deletion first, even on a client-only machine.
	// Keep this subscription across rebinds. Its first callback can be
	// immediate, and subscribing to it again here would cause a loop.
	stopDB, dbErr := subscribe("", id)
	if dbErr == nil {
		defer stopDB()
	}
	var stops []func()
	release := func() {
		for _, stop := range stops {
			stop()
		}
		stops = nil
	}
	defer release()
	rebind := true
	for ctx.Err() == nil {
		if rebind {
			release()
			for _, role := range []Role{Host, Relay} {
				// Missing or inaccessible roles must not disable the other.
				if stop, err := subscribe(role, id); err == nil {
					stops = append(stops, stop)
				}
			}
			if len(stops) == 0 && dbErr != nil {
				return dbErr
			}
			rebind = false
		}
		if ctx.Err() != nil {
			break
		}
		// Arm before the initial read. A zero mask also invalidates the
		// snapshot, but ordinary status callbacks never re-arm themselves.
		select {
		case <-events.refresh:
		default:
		}
		changed()
		select {
		case <-ctx.Done():
		case <-events.rebind:
			rebind = true
		case <-events.refresh:
		}
	}
	return ctx.Err()
}

// The empty role watches the service database. Open it separately so a
// denied ENUMERATE_SERVICE does not preclude monitoring installed services.
func subscribeRole(role Role, id uintptr) (func(), error) {
	var h windows.Handle
	var err error
	kind, callback := uint32(windows.SC_EVENT_DATABASE_CHANGE), databaseChanged
	if role == "" {
		h, err = windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	} else {
		manager, openErr := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
		if openErr != nil {
			return nil, openErr
		}
		defer windows.CloseServiceHandle(manager)
		h, err = windows.OpenService(manager, windows.StringToUTF16Ptr(role.spec().service), windows.SERVICE_QUERY_STATUS)
		kind, callback = windows.SC_EVENT_STATUS_CHANGE, serviceChanged
	}
	if err != nil {
		return nil, err
	}
	var main, properties uintptr
	if err := windows.SubscribeServiceChangeNotifications(h, kind, callback, id, &main); err != nil {
		windows.CloseServiceHandle(h)
		return nil, err
	}
	if role != "" {
		// Keep tracking starts/stops even if property notifications fail.
		if err := windows.SubscribeServiceChangeNotifications(h, windows.SC_EVENT_PROPERTY_CHANGE, callback, id, &properties); err != nil {
			properties = 0
		}
	}
	return func() {
		if properties != 0 {
			windows.UnsubscribeServiceChangeNotifications(properties)
		}
		windows.UnsubscribeServiceChangeNotifications(main)
		windows.CloseServiceHandle(h)
	}, nil
}

// WatchExit waits for a previously identified foreground process. A denied
// handle is not an exit: reporting one would cause repeated re-inspection.
func WatchExit(ctx context.Context, pid uint32) bool {
	return watchExit(ctx, pid, windows.OpenProcess)
}

func watchExit(ctx context.Context, pid uint32, open func(uint32, bool, uint32) (windows.Handle, error)) bool {
	if pid == 0 || ctx.Err() != nil {
		return false
	}
	process, err := open(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		// The process can disappear between inspection and OpenProcess.
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER) && ctx.Err() == nil
	}
	defer windows.CloseHandle(process)
	quit, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(quit)
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = windows.SetEvent(quit)
		close(done)
	})
	// Cancellation takes precedence even if both handles are signaled.
	event, err := windows.WaitForMultipleObjects([]windows.Handle{quit, process}, false, windows.INFINITE)
	if !stop() {
		<-done // SetEvent must finish before the handle can be recycled.
	}
	return err == nil && event == windows.WAIT_OBJECT_0+1 && ctx.Err() == nil
}

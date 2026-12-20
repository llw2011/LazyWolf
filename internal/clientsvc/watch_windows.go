//go:build windows

package clientsvc

import (
	"errors"
	"sync"

	"golang.org/x/sys/windows"
)

// WatchStatus arms both notifications before returning. Read the initial
// snapshot after subscribing. A notification invalidates the snapshot, not
// necessarily just one field: the service may already have changed again.
// changed runs on a worker and should only enqueue a refresh. The returned
// stop function is idempotent and waits for callbacks to finish.
func WatchStatus(changed func()) (func(), error) {
	if changed == nil {
		return nil, errors.New("missing status callback")
	}
	p, err := location()
	if err != nil {
		return nil, err
	}
	return watchStatusDir(p.state, changed, subscribeStatus)
}

// The tray only queries the service. Reuse the control path's callback,
// without requesting start, stop or configuration changes.
func subscribeStatus(event windows.Handle) (func(), error) {
	p, err := location()
	if err != nil {
		return nil, err
	}
	s, err := openManaged(p.exe, 0)
	if err != nil {
		return nil, err
	}
	var subscription uintptr
	if err := windows.SubscribeServiceChangeNotifications(s.Handle, windows.SC_EVENT_STATUS_CHANGE,
		statusChanged, uintptr(event), &subscription); err != nil {
		s.Close()
		return nil, err
	}
	return func() {
		windows.UnsubscribeServiceChangeNotifications(subscription)
		s.Close()
	}, nil
}

func watchStatusDir(path string, changed func(), subscribe func(windows.Handle) (func(), error)) (func(), error) {
	// WriteFileAtomic replaces connection.json by rename. Watch its parent,
	// not the old file handle. No access to the private profile is needed.
	files, err := windows.FindFirstChangeNotification(path, false, windows.FILE_NOTIFY_CHANGE_FILE_NAME)
	if err != nil {
		return nil, err
	}
	state, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		windows.FindCloseChangeNotification(files)
		return nil, err
	}
	quit, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(state)
		windows.FindCloseChangeNotification(files)
		return nil, err
	}
	unsubscribe, err := subscribe(state)
	if err != nil {
		windows.CloseHandle(quit)
		windows.CloseHandle(state)
		windows.FindCloseChangeNotification(files)
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer windows.FindCloseChangeNotification(files)
		defer windows.CloseHandle(state)
		defer unsubscribe()
		// Shutdown wins if several events are signalled at the same time.
		handles := []windows.Handle{quit, files, state}
		for {
			event, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if err != nil {
				return
			}
			switch event {
			case windows.WAIT_OBJECT_0 + 1:
				// Rearm before refreshing. A replacement during a refresh
				// must be able to signal another one.
				if err := windows.FindNextChangeNotification(files); err != nil {
					changed() // e.g. the installation was removed
					return
				}
			case windows.WAIT_OBJECT_0 + 2:
				// SCM status also changes on a crash without a final write.
			default:
				return
			}
			changed()
		}
	}()
	return sync.OnceFunc(func() {
		windows.SetEvent(quit)
		<-done
		windows.CloseHandle(quit)
	}), nil
}

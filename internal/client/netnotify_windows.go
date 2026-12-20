//go:build windows

package client

import (
	"sync"

	"golang.org/x/sys/windows"
)

// Network-change notifications through golang.org/x/sys/windows (already
// a dependency; winipcfg from wireguard/windows is not): IPv4 unicast
// address changes and IPv4 interface changes. The OS calls back on a
// thread-pool thread; a handler only arms a one-shot debounce timer.

var (
	notifyOnce               sync.Once
	addrCallback, ifCallback uintptr
	notifyMu                 sync.Mutex
	notifyHandlers           = map[uint64]func(){}
	notifyNextID             uint64
)

// The two callbacks are created once (windows.NewCallback slots are never
// freed) and fan out to every registered handler; no caller context is
// passed, so no Go pointer reaches the OS. A process normally runs one
// tunnel; extra handlers only cost a debounce timer each.
func notifyDispatch(_, _, typ uintptr) uintptr {
	if typ == windows.MibInitialNotification {
		return 0
	}
	notifyMu.Lock()
	fs := make([]func(), 0, len(notifyHandlers))
	for _, f := range notifyHandlers {
		fs = append(fs, f)
	}
	notifyMu.Unlock()
	for _, f := range fs {
		f()
	}
	return 0
}

func startNetNotify(onChange func()) (stop func(), err error) {
	notifyOnce.Do(func() {
		addrCallback = windows.NewCallback(notifyDispatch)
		ifCallback = windows.NewCallback(notifyDispatch)
	})
	notifyMu.Lock()
	notifyNextID++
	id := notifyNextID
	notifyHandlers[id] = onChange
	notifyMu.Unlock()
	unregister := func() {
		notifyMu.Lock()
		delete(notifyHandlers, id)
		notifyMu.Unlock()
	}
	var hAddr, hIf windows.Handle
	if err := windows.NotifyUnicastIpAddressChange(windows.AF_INET, addrCallback, nil, false, &hAddr); err != nil {
		unregister()
		return nil, err
	}
	if err := windows.NotifyIpInterfaceChange(windows.AF_INET, ifCallback, nil, false, &hIf); err != nil {
		_ = windows.CancelMibChangeNotify2(hAddr)
		unregister()
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			// CancelMibChangeNotify2 waits for callbacks in progress; the
			// handler is removed first, so nothing calls onChange after
			// stop returns.
			unregister()
			_ = windows.CancelMibChangeNotify2(hAddr)
			_ = windows.CancelMibChangeNotify2(hIf)
		})
	}, nil
}

// netNotifyHandlers counts registered handlers (tests).
func netNotifyHandlers() int {
	notifyMu.Lock()
	defer notifyMu.Unlock()
	return len(notifyHandlers)
}

//go:build windows

package clientsvc

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWatchStatusSCMAndAtomicReplacement(t *testing.T) {
	// Use an isolated directory and a synthetic SCM signal. Neither the
	// installed client nor the service manager is contacted.
	dir := t.TempDir()
	state := filepath.Join(dir, stateName)
	for _, suffix := range []string{"", ".first", ".second"} {
		if err := os.WriteFile(state+suffix, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var unsubscribed atomic.Int32
	subscribe := func(event windows.Handle) (func(), error) {
		// An update can occur before the worker has even entered its wait.
		if err := windows.SetEvent(event); err != nil {
			return nil, err
		}
		return func() { unsubscribed.Add(1) }, nil
	}
	events := make(chan struct{}, 1)
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	calls := 0
	stop, err := watchStatusDir(dir, func() {
		calls++
		select {
		case events <- struct{}{}:
		default:
		}
		if calls == 2 {
			// Hold the first file callback across the second replacement.
			<-resume
		}
	}, subscribe)
	if err != nil {
		t.Fatal(err)
	}
	var stopping bool
	defer func() {
		if !stopping {
			stop()
		}
	}()
	defer release()
	expect := func(what string) {
		t.Helper()
		select {
		case <-events:
		case <-time.After(5 * time.Second):
			t.Fatalf("missed %s notification", what)
		}
	}
	expect("service state")
	if err := os.Rename(state+".first", state); err != nil {
		t.Fatal(err)
	}
	expect("first publication")
	if err := os.Rename(state+".second", state); err != nil {
		t.Fatal(err)
	}
	release()
	expect("publication during a callback")

	finished := make(chan struct{})
	stopping = true
	go func() {
		stop()
		stop()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("idle status watcher did not terminate")
	}
	if unsubscribed.Load() != 1 {
		t.Fatalf("subscription released %d times", unsubscribed.Load())
	}
}

func TestWatchStatusSetupFailure(t *testing.T) {
	if stop, err := WatchStatus(nil); stop != nil || err == nil {
		t.Fatal("accepted a missing callback")
	}
	dir := t.TempDir()
	stop, err := watchStatusDir(dir, func() { t.Error("unexpected notification") },
		func(windows.Handle) (func(), error) { return nil, windows.ERROR_ACCESS_DENIED })
	if stop != nil || !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("lost service subscription error: %v", err)
	}
}

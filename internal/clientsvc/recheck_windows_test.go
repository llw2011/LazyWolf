package clientsvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"lazywolf/internal/devicecatalog"
)

func TestManagedRecheckPipe(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	pid := uint32(os.Getpid())
	name := fmt.Sprintf("%s.test.%d", recheckPipe(pid), time.Now().UnixNano())
	b, err := listenWindowPipe(name, "S-1-5-18", u.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.serveRechecks(ctx, func() error {
			switch calls.Add(1) {
			case 1:
				return nil
			case 2:
				return devicecatalog.ErrAuth
			default:
				cancel() // delivery must survive the service's own cancellation
				return devicecatalog.ErrDeviceUnauthorized
			}
		})
	}()
	defer func() { cancel(); <-done; b.close() }()
	if f, err := connectViewer(t.Context(), name, pid+1); err == nil {
		f.Close()
		t.Fatal("unexpected pipe owner accepted")
	}
	bad, err := connectViewer(t.Context(), name, pid)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = bad.Write([]byte{0xff})
	bad.Close()
	for i, want := range []error{nil, devicecatalog.ErrUnavailable, devicecatalog.ErrDeviceUnauthorized} {
		f, err := connectViewer(t.Context(), name, pid)
		if err != nil {
			t.Fatal(err)
		}
		err = requestRecheck(t.Context(), f)
		f.Close()
		if !errors.Is(err, want) || calls.Load() != int32(i+1) {
			t.Fatalf("request %d returned %v, expected %v, calls=%d", i, err, want, calls.Load())
		}
	}
}

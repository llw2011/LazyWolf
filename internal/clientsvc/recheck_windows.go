//go:build windows

package clientsvc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"lazywolf/internal/devicecatalog"
)

// Same installer-only ACL and process checks as the viewer, but independent
// of the single interactive window. No profile, address or credential crosses
// this pipe. Only the running service can decide which snapshot to check.
func recheckPipe(pid uint32) string {
	return fmt.Sprintf("\\\\.\\pipe\\LazyWolf.Desktop.Check.v1.%d", pid)
}

const (
	checkRequest byte = 1
	checkAllowed byte = 2
	checkDenied  byte = 3
	checkUnknown byte = 4
)

// RecheckDevice asks the current service to verify its own enrollment once.
// Call off the UI thread, then re-read CurrentDesktop. Old services have no
// pipe; only ErrDeviceUnauthorized is a confirmed denial.
func RecheckDevice(ctx context.Context, profile string, pid uint32) error {
	if !opaqueHex(profile, 64) || pid == 0 || ctx.Err() != nil {
		return errDesktop
	}
	current := func() bool {
		view, err := CurrentDesktop()
		return err == nil && view.PID == pid && view.Profile == profile
	}
	if !current() {
		return errDesktop
	}
	f, err := connectViewer(ctx, recheckPipe(pid), pid)
	if err != nil {
		return errDesktop
	}
	defer f.Close()
	// Recheck the SCM identity after connecting, before sending any command.
	if !current() {
		return errDesktop
	}
	return requestRecheck(ctx, f)
}

func requestRecheck(ctx context.Context, f *os.File) error {
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	if ctx.Err() != nil || f.SetDeadline(time.Now().Add(devicecatalog.Timeout+time.Second)) != nil {
		return errDesktop
	}
	if _, err := f.Write([]byte{checkRequest}); err != nil {
		return errDesktop
	}
	var code [1]byte
	if _, err := io.ReadFull(f, code[:]); err != nil || ctx.Err() != nil {
		return errDesktop
	}
	switch code[0] {
	case checkAllowed:
		return nil
	case checkDenied:
		return devicecatalog.ErrDeviceUnauthorized
	default:
		return devicecatalog.ErrUnavailable
	}
}

func (b *windowBridge) serveRechecks(ctx context.Context, check func() error) {
	// One pipe instance and one synchronous worker. New opens cannot pile up
	// HTTPS reads, including when an earlier desktop process has disappeared.
	b.serveLocal(ctx, func() {
		hello, stop := context.WithTimeout(ctx, 2*time.Second)
		var request [1]byte
		_, err := io.ReadFull(pipeIO{hello, b.handle}, request[:])
		stop()
		if err != nil || request[0] != checkRequest || ctx.Err() != nil {
			return
		}
		code := checkUnknown
		if err := check(); err == nil {
			code = checkAllowed
		} else if errors.Is(err, devicecatalog.ErrDeviceUnauthorized) {
			code = checkDenied
		}
		// An explicit refusal has already cancelled the run. Give the local
		// reader a bounded chance to receive it before DisconnectNamedPipe.
		reply, finish := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
		defer finish()
		pipe := pipeIO{reply, b.handle}
		if _, err := pipe.Write([]byte{code}); err == nil {
			_, _ = pipe.Read(request[:])
		}
	})
}

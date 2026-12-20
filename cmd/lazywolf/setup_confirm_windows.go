//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"

	"golang.org/x/sys/windows"
)

func setupConfirmationInterrupted(ctx context.Context) string {
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return "expired"
	case context.Canceled:
		return "cancelled"
	}
	return ""
}

// Windows can report a block while its prompt is still open. Use the
// snapshot only to skip an unnecessary prompt. Once the user confirms,
// let the actual callbacks determine reachability.
func setupReachReady(ctx context.Context, output io.Writer, status func(context.Context) string, confirm func(context.Context, io.Writer) string) string {
	if result := setupConfirmationInterrupted(ctx); result != "" {
		return result
	}
	state := status(ctx)
	if result := setupConfirmationInterrupted(ctx); result != "" {
		return result
	}
	if state == "off" || state == "allow" {
		return ""
	}
	decision := confirm(ctx, output)
	if result := setupConfirmationInterrupted(ctx); result != "" {
		return result
	}
	return decision
}

func setupSignalName(decision, id string) string {
	return `Local\LazyWolfReach-` + decision + "-" + id
}

// Inno's ExecAndLogOutput callback handles the READY line without writing it
// to a log and signals the corresponding event. Close on cancellation even
// if the parent never sees the line or exits without replying.
func waitForSetupConfirmation(ctx context.Context, w io.Writer) string {
	var nonce [16]byte
	rand.Read(nonce[:])
	id := hex.EncodeToString(nonce[:])
	var handles []windows.Handle
	for _, action := range []string{"Go", "Stop"} {
		name, err := windows.UTF16PtrFromString(setupSignalName(action, id))
		if err != nil {
			return "unknown"
		}
		h, err := windows.CreateEvent(nil, 1, 0, name)
		if h != 0 {
			defer windows.CloseHandle(h)
		}
		if err != nil || h == 0 {
			return "unknown"
		}
		handles = append(handles, h)
	}
	if result := setupConfirmationInterrupted(ctx); result != "" {
		return result
	}
	if _, err := fmt.Fprintf(w, "LWREADY:%s\r\n", id); err != nil {
		return "unknown"
	}
	// Standard output is an unbuffered OS pipe. Support buffered callers too.
	if b, ok := w.(interface{ Flush() error }); ok && b.Flush() != nil {
		return "unknown"
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		_ = windows.SetEvent(handles[1])
	})
	event, err := windows.WaitForMultipleObjects(handles, false, 90000)
	if !stop() {
		<-stopped
	}
	if result := setupConfirmationInterrupted(ctx); result != "" {
		return result
	}
	switch {
	case err != nil:
		return "unknown"
	case event == uint32(windows.WAIT_TIMEOUT):
		return "expired"
	case event == windows.WAIT_OBJECT_0+1:
		return "cancelled"
	case event == windows.WAIT_OBJECT_0:
		return ""
	}
	return "unknown"
}

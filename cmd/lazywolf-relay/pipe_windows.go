//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"lazywolf/internal/relaypair"
)

const (
	panelPipeName = "\\\\.\\pipe\\LazyWolf.Relay.Panel.v1"
	// GENERIC_WRITE also grants permission to create further pipe instances.
	// The panel needs only data access, attribute access and owner verification.
	panelRights = windows.SYNCHRONIZE | windows.READ_CONTROL | windows.FILE_READ_DATA |
		windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES
	panelReplyLimit = 2048
	panelTimeout    = 5 * time.Second
)

var (
	errPanelPipe     = errors.New("relay control unavailable")
	waitForPanelPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")
)

// A one-use invitation may appear only in the reply to its issuer.
type panelState struct {
	Address string
	Paired  bool
	Online  bool
	Expires int64
	Code    string
}

func (panelState) String() string   { return "[relay status]" }
func (panelState) GoString() string { return "[relay status]" }

func panelCommand(action string) bool {
	switch action {
	case "STATUS", "INVITE", "ROTATE", "CANCEL", "REVOKE":
		return true
	}
	return false
}

func validPanelReply(action string, state panelState) bool {
	addr, err := relaypair.Address(state.Address)
	if err != nil || addr != state.Address {
		return false
	}
	if action == "INVITE" || action == "ROTATE" {
		_, err := relaypair.Parse(state.Code, "")
		return err == nil
	}
	return state.Code == "" && panelCommand(action)
}

func startRelayPipe(parent context.Context, handle func(string) (panelState, error)) (func(), error) {
	// Only LocalSystem and enabled members of BUILTIN\Administrators. Filtered
	// user tokens cannot use their deny-only Administrators SID for access.
	dacl := fmt.Sprintf("O:SYD:P(A;;GA;;;SY)(A;;0x%x;;;BA)", panelRights)
	return listenRelayPanel(parent, panelPipeName, dacl, handle)
}

func listenRelayPanel(parent context.Context, name, dacl string, handle func(string) (panelState, error)) (func(), error) {
	if parent.Err() != nil || handle == nil {
		return nil, errPanelPipe
	}
	sd, err := windows.SecurityDescriptorFromString(dacl)
	if err != nil {
		return nil, errPanelPipe
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(name),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, panelReplyLimit, 64, 1000, &sa)
	if err != nil {
		return nil, errPanelPipe
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer windows.CloseHandle(h)
		for ctx.Err() == nil {
			_, err := panelIO(ctx, h, nil, false)
			switch err {
			case nil, windows.ERROR_PIPE_CONNECTED:
				servePanelRequest(ctx, h, handle)
			case windows.ERROR_NO_DATA, windows.ERROR_BROKEN_PIPE, windows.ERROR_PIPE_NOT_CONNECTED:
			default:
				return
			}
			_ = windows.DisconnectNamedPipe(h)
		}
	}()
	return func() { cancel(); <-done }, nil
}

func servePanelRequest(parent context.Context, h windows.Handle, handle func(string) (panelState, error)) {
	ctx, cancel := context.WithTimeout(parent, panelTimeout)
	defer cancel()
	var command [8]byte
	n, err := panelIO(ctx, h, command[:], false)
	if err != nil || ctx.Err() != nil {
		return
	}
	action := string(command[:n])
	if !panelCommand(action) {
		return
	}
	state, err := handle(action)
	if err != nil || !validPanelReply(action, state) {
		return
	}
	reply, err := json.Marshal(state)
	defer clear(reply)
	if err != nil || len(reply) > panelReplyLimit {
		return
	}
	if _, err := panelIO(ctx, h, reply, true); err != nil {
		return
	}
	// DisconnectNamedPipe discards unread buffers. Wait for a single ACK (or
	// client close) with the same deadline, never an unbounded FlushFileBuffers.
	_, _ = panelIO(ctx, h, command[:1], false)
}

// One overlapped operation at a time. Wait for cancellation to finish before
// freeing the event, reusing the handle or letting the buffer leave scope.
func panelIO(ctx context.Context, h windows.Handle, b []byte, write bool) (uint32, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(event)
	ov := &windows.Overlapped{HEvent: event}
	var n uint32
	switch {
	case b == nil:
		err = windows.ConnectNamedPipe(h, ov)
	case write:
		err = windows.WriteFile(h, b, &n, ov)
	default:
		err = windows.ReadFile(h, b, &n, ov)
	}
	if err == windows.ERROR_IO_PENDING {
		finished := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			_ = windows.CancelIoEx(h, ov)
			close(finished)
		})
		err = windows.GetOverlappedResult(h, ov, &n, true)
		if !stop() {
			<-finished
		}
	} else if err == nil && b != nil {
		// For an overlapped handle the transferred byte count belongs to
		// the OVERLAPPED record even on immediate completion.
		err = windows.GetOverlappedResult(h, ov, &n, false)
	}
	runtime.KeepAlive(b)
	if err == nil && (ctx.Err() != nil || write && int(n) != len(b)) {
		return 0, errPanelPipe
	}
	return n, err
}

func openPanelPipe(name string) (windows.Handle, error) {
	path := windows.StringToUTF16Ptr(name)
	open := func() (windows.Handle, error) {
		return windows.CreateFile(path, panelRights, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	}
	h, err := open()
	if err == windows.ERROR_PIPE_BUSY {
		// Another command may be completing its acknowledgement. Wait once for
		// the next accept, never retransmit a command after a lost response.
		ok, _, _ := waitForPanelPipe.Call(uintptr(unsafe.Pointer(path)), 1000)
		if ok != 0 {
			h, err = open()
		}
	}
	if err != nil {
		return 0, errPanelPipe
	}
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	if windows.SetNamedPipeHandleState(h, &mode, nil, nil) != nil {
		windows.CloseHandle(h)
		return 0, errPanelPipe
	}
	return h, nil
}

func panelServerMatches(h windows.Handle, pid uint32) bool {
	var peer uint32
	if pid == 0 || windows.GetNamedPipeServerProcessId(h, &peer) != nil || peer != pid {
		return false
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	return err == nil && owner != nil && owner.IsWellKnown(windows.WinLocalSystemSid)
}

func relayAction(action string) (panelState, error) {
	if !panelCommand(action) || !windows.GetCurrentProcessToken().IsElevated() {
		return panelState{}, errPanelPipe
	}
	h, err := openPanelPipe(panelPipeName)
	if err != nil {
		return panelState{}, errPanelPipe
	}
	defer windows.CloseHandle(h)
	// Check the open handle against the service registered for this exact
	// installation, before sending a command to a possibly squatted pipe.
	pid, err := ownedRelayServicePID()
	if err != nil || !panelServerMatches(h, pid) {
		return panelState{}, errPanelPipe
	}
	ctx, cancel := context.WithTimeout(context.Background(), panelTimeout)
	defer cancel()
	return exchangePanel(ctx, h, action)
}

func exchangePanel(ctx context.Context, h windows.Handle, action string) (panelState, error) {
	if !panelCommand(action) {
		return panelState{}, errPanelPipe
	}
	if _, err := panelIO(ctx, h, []byte(action), true); err != nil {
		return panelState{}, errPanelPipe
	}
	var reply [panelReplyLimit]byte
	defer clear(reply[:])
	n, err := panelIO(ctx, h, reply[:], false)
	if err != nil {
		return panelState{}, errPanelPipe
	}
	_, _ = panelIO(ctx, h, []byte{1}, true)
	var state panelState
	if json.Unmarshal(reply[:n], &state) != nil || !validPanelReply(action, state) {
		return panelState{}, errPanelPipe
	}
	return state, nil
}

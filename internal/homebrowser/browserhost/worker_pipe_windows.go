//go:build windows

package browserhost

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"lazywolf/internal/homebrowser"
	"lazywolf/internal/homebrowser/internal/singlepage"
)

const (
	workerSwitch     = "--lazywolf-window-worker"
	workerPipePrefix = "\\\\.\\pipe\\LazyWolf.Window."
	// No FILE_CREATE_PIPE_INSTANCE (included in GENERIC_WRITE).
	workerPipeRights = windows.SYNCHRONIZE | windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES |
		windows.FILE_WRITE_ATTRIBUTES | windows.FILE_READ_DATA | windows.FILE_WRITE_DATA
)

func newWorkerPipe(sid string) (windows.Handle, string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return 0, "", err
	}
	name := strconv.Itoa(os.Getpid()) + "-" + hex.EncodeToString(nonce[:])
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("O:SYD:P(A;;GA;;;SY)(A;;0x%x;;;%s)", workerPipeRights, sid))
	if err != nil {
		return 0, "", err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(workerPipePrefix+name),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, 64<<10, 16<<10, 0, &sa)
	return h, name, err
}

func parseWorkerName(name string) (uint32, bool) {
	prefix, nonce, found := strings.Cut(name, "-")
	if !found || len(nonce) != 32 || len(prefix) > 10 {
		return 0, false
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		return 0, false
	}
	pid, err := strconv.ParseUint(prefix, 10, 32)
	return uint32(pid), err == nil && pid > 0 && strconv.FormatUint(pid, 10) == prefix
}

// TryWorker runs before regular command parsing. This entry point cannot be
// used as a renderer by passing a URL or opening a user-controlled pipe.
func TryWorker(args []string) (int, bool) {
	if len(args) == 0 || args[0] != workerSwitch {
		return 0, false
	}
	if len(args) != 2 || !singlepage.Available() {
		return 10, true
	}
	pid, ok := parseWorkerName(args[1])
	if !ok {
		return 11, true
	}
	t, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return 12, true
	}
	var session uint32
	err = windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session)
	identity := workerIdentity(t, session)
	t.Close()
	if err != nil || identity == "" {
		return 13, true
	}
	if present, known := sessionHasUser(session); !known || !present {
		return 13, true
	}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(workerPipePrefix+args[1]), workerPipeRights, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return 14, true
	}
	// Query the authenticated pipe itself. A restricted child need not (and
	// often cannot) open or query a LocalSystem service process directly.
	var peer uint32
	if windows.GetNamedPipeServerProcessId(h, &peer) != nil || peer != pid {
		windows.CloseHandle(h)
		return 15, true
	}
	if !pipeServerSession(h, 0) {
		windows.CloseHandle(h)
		return 18, true
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		windows.CloseHandle(h)
		return 19, true
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsWellKnown(windows.WinLocalSystemSid) {
		windows.CloseHandle(h)
		return 16, true
	}
	if serveWorker(os.NewFile(uintptr(h), "window-worker"), OpenLocal) != nil {
		return 17, true
	}
	return 0, true
}

var getPipeServerSession = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNamedPipeServerSessionId")

func pipeServerSession(pipe windows.Handle, want uint32) bool {
	var session uint32
	ok, _, _ := getPipeServerSession.Call(uintptr(pipe), uintptr(unsafe.Pointer(&session)))
	return ok != 0 && session == want
}

// Anonymous handle inheritance does not work across Windows sessions. A
// private, local, one-shot pipe verifies BOTH ends against the exact launcher
// and launched process. The service retains the process handle throughout.
func connectWorker(ctx context.Context, pipe windows.Handle, proc windows.ProcessInformation) bool {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(event)
	ov := &windows.Overlapped{HEvent: event}
	switch windows.ConnectNamedPipe(pipe, ov) {
	case nil, windows.ERROR_PIPE_CONNECTED:
	case windows.ERROR_IO_PENDING:
		cancelled := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			_ = windows.CancelIoEx(pipe, ov)
			close(cancelled)
		})
		signalled, err := windows.WaitForMultipleObjects([]windows.Handle{event, proc.Process}, false, 8000)
		if !stop() {
			<-cancelled
		}
		if err != nil || signalled != windows.WAIT_OBJECT_0 {
			_ = windows.CancelIoEx(pipe, ov)
		}
		var n uint32
		if windows.GetOverlappedResult(pipe, ov, &n, true) != nil {
			return false
		}
	default:
		return false
	}
	var pid uint32
	if ctx.Err() != nil || windows.GetNamedPipeClientProcessId(pipe, &pid) != nil || pid != proc.ProcessId {
		return false
	}
	// A PID alone is not a lifetime guarantee. Check the original process
	// handle immediately before admitting this connection.
	state, err := windows.WaitForSingleObject(proc.Process, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}

func waitWorker(h windows.Handle) error {
	defer windows.CloseHandle(h)
	result, err := windows.WaitForSingleObject(h, 7000)
	if err != nil || result != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(h, 1)
		_, _ = windows.WaitForSingleObject(h, 1000)
		return errors.New("browserhost: worker shutdown timed out")
	}
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil || code != 0 {
		workerStage("worker exit", windows.Errno(code))
		return errors.New("browserhost: worker failed")
	}
	return nil
}

func workerEnvironment(t windows.Token) ([]uint16, error) {
	env, err := t.Environ(false)
	if err != nil {
		return nil, err
	}
	var block []uint16
	for _, value := range env {
		key, _, _ := strings.Cut(value, "=")
		switch strings.ToUpper(key) {
		case "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA":
			block = append(block, windows.StringToUTF16(value)...)
		}
	}
	if len(block) == 0 {
		return nil, homebrowser.ErrInvalidSession
	}
	return append(block, 0), nil
}

func (u workerUser) launch(ctx context.Context) (*os.File, func() error, error) {
	env, err := workerEnvironment(u.token)
	if err != nil || ctx.Err() != nil || u.session != loggedInSession() {
		workerStage("session or environment changed", err)
		return nil, nil, homebrowser.ErrInvalidSession
	}
	pipe, name, err := newWorkerPipe(u.sid)
	if err != nil {
		workerStage("private pipe creation failed", err)
		return nil, nil, err
	}
	// Empty is intentional and different from nil. Do not request access to
	// an interactive desktop, or inherit the service's station in session 0.
	startup := windows.StartupInfo{
		Desktop: windows.StringToUTF16Ptr(""),
		Flags:   windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_HIDE,
	}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	cmd := windows.ComposeCommandLine([]string{u.exe, workerSwitch, name})
	var proc windows.ProcessInformation
	if err = windows.CreateProcessAsUser(u.token, windows.StringToUTF16Ptr(u.exe), windows.StringToUTF16Ptr(cmd),
		nil, nil, false, windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT,
		&env[0], windows.StringToUTF16Ptr(filepath.Dir(u.exe)), &startup, &proc); err != nil {
		windows.CloseHandle(pipe)
		workerStage("worker launch failed", err)
		return nil, nil, err
	}
	windows.CloseHandle(proc.Thread)
	if !connectWorker(ctx, pipe, proc) || u.session != loggedInSession() {
		workerStage("worker identity handshake failed", nil)
		windows.CloseHandle(pipe)
		_ = waitWorker(proc.Process)
		return nil, nil, homebrowser.ErrInvalidSession
	}
	workerStage("worker connected", nil)
	return os.NewFile(uintptr(pipe), "window-service"), func() error { return waitWorker(proc.Process) }, nil
}

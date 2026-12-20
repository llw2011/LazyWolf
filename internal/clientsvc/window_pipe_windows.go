package clientsvc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"lazywolf/internal/client"
	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
)

// No GENERIC_WRITE: creating another named pipe instance is not a viewer right.
const viewerRights = windows.SYNCHRONIZE | windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES

func windowPipe(pid uint32) string {
	return fmt.Sprintf("\\\\.\\pipe\\LazyWolf.Desktop.Window.v1.%d", pid)
}

// Existing installations already have an installer-only read/execute ACE on
// the protected status directory. Only that account may control the viewer.
// Don't fall back to a group or to the currently active console user.
func controllerSID(sd *windows.SECURITY_DESCRIPTOR, service *windows.SID) (string, error) {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return "", errDesktop
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 4 {
		return "", errDesktop
	}
	var id string
	var found int
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &a) != nil || a.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return "", errDesktop
		}
		sid := (*windows.SID)(unsafe.Pointer(&a.SidStart))
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			found |= 1
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			found |= 2
		case sid.Equals(service):
			found |= 4
		default:
			mask := uint32(a.Mask)
			if mask != windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE && mask != windows.GENERIC_READ|windows.GENERIC_EXECUTE {
				return "", errDesktop
			}
			id = sid.String()
		}
	}
	if found != 7 || id == "" {
		return "", errDesktop
	}
	return id, nil
}

type windowBridge struct{ handle windows.Handle }

func newWindowBridge(p locations) (*windowBridge, error) {
	return newLocalBridge(p, windowPipe(uint32(os.Getpid())))
}

func newLocalBridge(p locations, name string) (*windowBridge, error) {
	if !plainPath(p.state, true) {
		return nil, errDesktop
	}
	// Register already verified the installer SID when granting the status
	// ACE. Resolve only the local service here, never an offline domain.
	sid, _, _, err := windows.LookupSID("", clientAccount)
	if err != nil {
		return nil, errDesktop
	}
	sd, err := windows.GetNamedSecurityInfo(p.state, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, errDesktop
	}
	user, err := controllerSID(sd, sid)
	if err != nil {
		return nil, err
	}
	return listenWindowPipe(name, sid.String(), user)
}

func listenWindowPipe(name, service, user string) (*windowBridge, error) {
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;;GA;;;%s)(A;;0x%x;;;%s)", service, viewerRights, user))
	if err != nil {
		return nil, errDesktop
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(name),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 64<<10, 8192, 1000, &sa)
	if err != nil {
		return nil, errDesktop
	}
	return &windowBridge{handle: h}, nil
}

func (b *windowBridge) close() { _ = windows.CloseHandle(b.handle) }

// Keep the first and only instance until SCM shutdown. DisconnectNamedPipe
// invalidates the old viewer even if it has not closed its end yet. Complete
// cancellation of each operation before reusing the handle or its buffer.
type pipeIO struct {
	ctx context.Context
	h   windows.Handle
}

func (p pipeIO) Read(buf []byte) (int, error)  { return p.transfer(buf, false) }
func (p pipeIO) Write(buf []byte) (int, error) { return p.transfer(buf, true) }

func (p pipeIO) transfer(buf []byte, write bool) (int, error) {
	if err := p.ctx.Err(); err != nil {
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
	case buf == nil:
		err = windows.ConnectNamedPipe(p.h, ov)
		if err == windows.ERROR_PIPE_CONNECTED {
			return 0, nil
		}
	case write:
		err = windows.WriteFile(p.h, buf, &n, ov)
	default:
		err = windows.ReadFile(p.h, buf, &n, ov)
	}
	if err == windows.ERROR_IO_PENDING {
		done := make(chan struct{})
		stop := context.AfterFunc(p.ctx, func() { _ = windows.CancelIoEx(p.h, ov); close(done) })
		err = windows.GetOverlappedResult(p.h, ov, &n, true)
		if !stop() {
			<-done
		}
	} else if err == nil && buf != nil {
		err = windows.GetOverlappedResult(p.h, ov, &n, false)
	}
	runtime.KeepAlive(buf)
	if err != nil {
		return 0, err
	}
	if buf != nil && (n == 0 || write && int(n) != len(buf)) {
		return 0, io.ErrUnexpectedEOF
	}
	return int(n), p.ctx.Err()
}

func (b *windowBridge) run(ctx context.Context, t *client.Tunnel) {
	b.serve(ctx, 24*time.Second, func(ctx context.Context, id string, size devicecatalog.WindowSize) (client.WindowStream, error) {
		live := t.Snapshot()
		if !live.Connected || live.NoNetwork || live.LastHandshake.IsZero() {
			return nil, devicecatalog.ErrUnavailable
		}
		return t.OpenWindow(ctx, id, size)
	})
}

func (b *windowBridge) serve(ctx context.Context, dialTimeout time.Duration, open windowOpen) {
	b.serveLocal(ctx, func() { serveViewer(ctx, b.handle, dialTimeout, open) })
}

func (b *windowBridge) serveLocal(ctx context.Context, serve func()) {
	for ctx.Err() == nil {
		_, err := (pipeIO{ctx, b.handle}).transfer(nil, false)
		if err == nil {
			serve()
		} else if err != windows.ERROR_NO_DATA && err != windows.ERROR_BROKEN_PIPE && err != windows.ERROR_PIPE_NOT_CONNECTED {
			return
		}
		_ = windows.DisconnectNamedPipe(b.handle)
	}
}

func checkWindowView(view DesktopView, err error, profile string, pid uint32, s desktop.Service) error {
	if err != nil || view.Phase != "已连接" || view.PID == 0 {
		return devicecatalog.ErrUnavailable
	}
	if view.NeedsUpdate {
		return devicecatalog.ErrUnsupported
	}
	if view.PID != pid || view.Profile != profile || !slices.Contains(view.Services, s) {
		return devicecatalog.ErrAuth
	}
	return nil
}

// Bind the same service activation and the same launch row on both sides of
// opening the pipe. Even a matching pipe name alone is never trusted.
func OpenWindow(ctx context.Context, profile string, pid uint32, s desktop.Service, size devicecatalog.WindowSize) (client.WindowStream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.IsWindow() || !size.Valid() || pid == 0 || !opaqueHex(profile, 64) {
		return nil, errDesktop
	}
	current := func() error {
		view, err := CurrentDesktop()
		return checkWindowView(view, err, profile, pid, s)
	}
	if err := current(); err != nil {
		return nil, err
	}
	f, err := connectViewer(ctx, windowPipe(pid), pid)
	if err != nil {
		return nil, err
	}
	if err := current(); err != nil {
		f.Close()
		return nil, err
	}
	return requestWindow(ctx, f, s.ID, size)
}

var waitViewerPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")

func connectViewer(ctx context.Context, name string, pid uint32) (*os.File, error) {
	path := windows.StringToUTF16Ptr(name)
	connect := func() (windows.Handle, error) {
		return windows.CreateFile(path, viewerRights, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h, err := connect()
	if err == windows.ERROR_PIPE_BUSY {
		// Back followed by Open can beat DisconnectNamedPipe. Wait once for
		// the server to listen again, without preempting an active viewer.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ok, _, _ := waitViewerPipe.Call(uintptr(unsafe.Pointer(path)), 500)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if ok != 0 {
			h, err = connect()
		}
	}
	if err == windows.ERROR_PIPE_BUSY {
		return nil, devicecatalog.ErrWindowBusy
	}
	if err != nil {
		return nil, errDesktop
	}
	if err := ctx.Err(); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	var peer uint32
	if pid == 0 || windows.GetNamedPipeServerProcessId(h, &peer) != nil || peer != pid {
		windows.CloseHandle(h)
		return nil, errDesktop
	}
	return os.NewFile(uintptr(h), name), nil
}

// Length framing prevents incomplete writes or reads from being interpreted
// as separate gestures. Per-direction limits are checked before allocation.
type viewerPipe struct {
	f    *os.File
	stop func() bool
	once sync.Once
}

func (v *viewerPipe) Close() error {
	var err error
	v.once.Do(func() { v.stop(); err = v.f.Close() })
	return err
}

func (v *viewerPipe) ReadMessage() ([]byte, error) {
	return readFrame(v.f, devicecatalog.WindowImageMax)
}
func (v *viewerPipe) WriteMessage(p []byte) error {
	return writeFrame(v.f, p, devicecatalog.WindowInputMax)
}

func readFrame(f io.Reader, limit int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > uint32(limit) {
		return nil, devicecatalog.ErrReply
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeFrame(f io.Writer, buf []byte, limit int) error {
	if len(buf) == 0 || len(buf) > limit {
		return devicecatalog.ErrReply
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(buf)))
	if _, err := f.Write(header[:]); err != nil {
		return err
	}
	_, err := f.Write(buf)
	return err
}

// The local protocol has one fixed-size request and a one-byte result.
// It cannot carry a URL, path, token or a remote error message.
// Keep codes 0 through 4 stable for earlier installations.
const windowUnavailableCode = 4

var windowResults = [...]error{
	nil, devicecatalog.ErrAuth, devicecatalog.ErrWindowBusy, devicecatalog.ErrThrottled, devicecatalog.ErrUnavailable,
	context.DeadlineExceeded, devicecatalog.ErrUnsupported, devicecatalog.ErrReply,
}

func windowResultCode(err error) byte {
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		err = context.DeadlineExceeded
	}
	for i, cause := range windowResults {
		if errors.Is(err, cause) {
			return byte(i)
		}
	}
	return windowUnavailableCode
}

func requestWindow(ctx context.Context, f *os.File, id string, size devicecatalog.WindowSize) (client.WindowStream, error) {
	v := &viewerPipe{f: f, stop: context.AfterFunc(ctx, func() { f.Close() })}
	success := false
	defer func() {
		if !success {
			_ = v.Close()
		}
	}()
	if ctx.Err() != nil || !opaqueHex(id, 32) || !size.Valid() || f.SetDeadline(time.Now().Add(25*time.Second)) != nil {
		return nil, errDesktop
	}
	var req [36]byte
	copy(req[:], id)
	binary.BigEndian.PutUint16(req[32:], uint16(size.Width))
	binary.BigEndian.PutUint16(req[34:], uint16(size.Height))
	if _, err := f.Write(req[:]); err != nil {
		return nil, errDesktop
	}
	var status [1]byte
	if _, err := io.ReadFull(f, status[:]); err != nil || int(status[0]) >= len(windowResults) {
		return nil, errDesktop
	}
	if e := windowResults[status[0]]; e != nil {
		return nil, e
	}
	if ctx.Err() != nil || f.SetDeadline(time.Time{}) != nil {
		return nil, errDesktop
	}
	success = true
	return v, nil
}

type windowOpen func(context.Context, string, devicecatalog.WindowSize) (client.WindowStream, error)

// Keep the same reader across the handshake. Buffer one early gesture so
// the next read still observes a viewer disconnect while the dial is pending.
func readViewerInput(ctx context.Context, h windows.Handle, input chan<- []byte) {
	for {
		p, err := readFrame(pipeIO{ctx, h}, devicecatalog.WindowInputMax)
		if err != nil {
			return
		}
		select {
		case input <- p:
		case <-ctx.Done():
			clear(p)
			return
		}
	}
}

func serveViewer(parent context.Context, h windows.Handle, dialTimeout time.Duration, open windowOpen) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var req [36]byte
	handshake, stop := context.WithTimeout(ctx, 5*time.Second)
	_, err := io.ReadFull(pipeIO{handshake, h}, req[:])
	stop()
	if err != nil {
		return
	}
	id := string(req[:32])
	size := devicecatalog.WindowSize{Width: int(binary.BigEndian.Uint16(req[32:])), Height: int(binary.BigEndian.Uint16(req[34:]))}
	if !opaqueHex(id, 32) || !size.Valid() {
		return
	}
	input := make(chan []byte, 1)
	go func() {
		defer close(input)
		defer cancel()
		readViewerInput(ctx, h, input)
	}()
	defer func() {
		cancel()
		for p := range input {
			clear(p)
		}
	}()
	// A successful stream retains the dial context for its entire lifetime.
	// Expiring just the dial must leave the local pipe alive for the reply.
	dial, stopDial := context.WithCancel(ctx)
	defer stopDial()
	timer := time.AfterFunc(dialTimeout, stopDial)
	remote, err := open(dial, id, size)
	if !timer.Stop() {
		if remote != nil {
			_ = remote.Close()
		}
		err = context.DeadlineExceeded
	}
	ack, finish := context.WithTimeout(ctx, 3*time.Second)
	defer finish()
	if err != nil {
		if _, err := (pipeIO{ack, h}).Write([]byte{windowResultCode(err)}); err == nil {
			// The existing reader observes the client closing after the error.
			// Disconnecting sooner could discard the unread reply.
			<-ack.Done()
		}
		return
	}
	closeRemote := sync.OnceFunc(func() { _ = remote.Close() })
	defer closeRemote()
	stopClose := context.AfterFunc(ctx, closeRemote)
	defer stopClose()
	if _, err := (pipeIO{ack, h}).Write([]byte{0}); err != nil {
		return
	}
	// Only forward validated input after the success reply. Join the writer
	// before draining any pending input and reusing the pipe handle.
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		for p := range input {
			_, err := devicecatalog.DecodeWindowInput(p, size)
			if err == nil && ctx.Err() == nil {
				err = remote.WriteMessage(p)
			}
			clear(p)
			if err != nil {
				return
			}
		}
	}()
	defer func() { cancel(); <-done }()
	for {
		p, err := remote.ReadMessage()
		if err != nil {
			break
		}
		// A hung GUI cannot hold the device's only viewer indefinitely.
		frame, release := context.WithTimeout(ctx, 5*time.Second)
		err = writeFrame(pipeIO{frame, h}, p, devicecatalog.WindowImageMax)
		release()
		if err != nil {
			break
		}
	}
}

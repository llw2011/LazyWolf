//go:build windows

package localupdate

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/ota"
	"lazywolf/internal/winelevate"
	"lazywolf/internal/winlocal"
)

const (
	bridgeSwitch = "-read-local-update"
	bridgePrefix = "\\\\.\\pipe\\LazyWolf.LocalUpdate."
	// GENERIC_WRITE would also permit creating another pipe instance.
	bridgeAccess = windows.SYNCHRONIZE | windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES
	bridgeLimit  = 2 * time.Minute
	readHeader   = 1
	readBundle   = 2
)

// Success is the helper PID, checked against the kernel's pipe peer. The
// launcher holds the elevated process handle until it reads this exit code.
const (
	bridgeUnavailable = 0x7fff0000 + iota
	bridgeInvalid
	bridgeEmpty
)

func bridgeName() string {
	var nonce [16]byte
	rand.Read(nonce[:])
	return strconv.Itoa(os.Getpid()) + "-" + hex.EncodeToString(nonce[:])
}

func bridgePID(name string) uint32 {
	s, nonce, ok := strings.Cut(name, "-")
	if !ok || len(s) > 10 || len(nonce) != 32 {
		return 0
	}
	pid, err := strconv.ParseUint(s, 10, 32)
	if err != nil || strconv.FormatUint(pid, 10) != s {
		return 0
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		return 0
	}
	return uint32(pid)
}

func listenBridge(name string) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;;0x%x;;;BA)", bridgeAccess))
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	return windows.CreateNamedPipe(windows.StringToUTF16Ptr(bridgePrefix+name),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 16, 128<<10, 0, &sa)
}

func acceptBridge(ctx context.Context, h windows.Handle) (uint32, error) {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(event)
	ov := &windows.Overlapped{HEvent: event}
	switch err := windows.ConnectNamedPipe(h, ov); err {
	case nil, windows.ERROR_PIPE_CONNECTED:
	case windows.ERROR_IO_PENDING:
		done := make(chan struct{})
		stop := context.AfterFunc(ctx, func() { _ = windows.CancelIoEx(h, ov); close(done) })
		var n uint32
		err = windows.GetOverlappedResult(h, ov, &n, true)
		if !stop() {
			<-done
		}
		if err != nil {
			return 0, err
		}
	default:
		return 0, err
	}
	var pid uint32
	if ctx.Err() != nil || windows.GetNamedPipeClientProcessId(h, &pid) != nil || pid == 0 || pid >= bridgeUnavailable {
		return 0, ota.ErrUnavailable
	}
	return pid, nil
}

// The administrator accepts only a pipe owned by the same desktop image
// in this logon session. The pipe name alone never grants access.
func bridgeLauncher(h windows.Handle, pid uint32) bool {
	var peer, session, ours uint32
	if pid == 0 || windows.GetNamedPipeServerProcessId(h, &peer) != nil || peer != pid ||
		windows.ProcessIdToSessionId(peer, &session) != nil ||
		windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &ours) != nil || ours != session || ours == 0 {
		return false
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(process)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	exe, err := os.Executable()
	if err != nil || windows.QueryFullProcessImageName(process, 0, &buf[0], &n) != nil ||
		!strings.EqualFold(windows.UTF16ToString(buf[:n]), exe) {
		return false
	}
	state, err := windows.WaitForSingleObject(process, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}

// HandleHelper runs before normal desktop startup. The only argument is a
// one-shot local pipe ID. Neither endpoint supplies the privileged file path.
func HandleHelper(args []string) (int, bool) {
	if len(args) == 0 || args[0] != bridgeSwitch {
		return 0, false
	}
	if len(args) != 2 || bridgePID(args[1]) == 0 || !windows.GetCurrentProcessToken().IsElevated() {
		return bridgeUnavailable, true
	}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(bridgePrefix+args[1]), bridgeAccess, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err != nil {
		return bridgeUnavailable, true
	}
	if !bridgeLauncher(h, bridgePID(args[1])) {
		windows.CloseHandle(h)
		return bridgeUnavailable, true
	}
	pipe := os.NewFile(uintptr(h), "local-update")
	defer pipe.Close()
	ctx, cancel := context.WithTimeout(context.Background(), bridgeLimit)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { pipe.Close() })
	defer stop()
	err = sendBridge(ctx, pipe)
	switch {
	case errors.Is(err, ota.ErrNoUpdate):
		return bridgeEmpty, true
	case errors.Is(err, ota.ErrInvalid):
		return bridgeInvalid, true
	case err != nil || ctx.Err() != nil:
		return bridgeUnavailable, true
	}
	return os.Getpid(), true
}

func sendBridge(ctx context.Context, pipe io.ReadWriter) error {
	var request [1]byte
	if _, err := io.ReadFull(pipe, request[:]); err != nil || request[0] != readHeader && request[0] != readBundle {
		return ota.ErrUnavailable
	}
	f, s, err := openPublished(ctx)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := writePackage(pipe, f, s, request[0]); err != nil {
		return err
	}
	// A publication withdrawn during the copy must not reach installation.
	return stillPublished(ctx, f, s)
}

func writePackage(pipe io.Writer, f io.Reader, s ota.Signed, mode byte) error {
	got, header, err := ota.ReadHeaderWithKey(f, ota.Windows, ota.ReleaseKey())
	if err != nil || got != s || s.Manifest.Rollback {
		return ota.ErrInvalid
	}
	if err := binary.Write(pipe, binary.BigEndian, int64(len(header))+s.Manifest.Size); err != nil {
		return err
	}
	if _, err := pipe.Write(header); err != nil {
		return err
	}
	if mode == readBundle {
		_, err = io.CopyN(pipe, f, s.Manifest.Size)
	}
	return err
}

func readBridge(ctx context.Context, pipe io.ReadWriter, want ota.Signed, dir string, progress func(int64, int64)) (ota.Signed, string, error) {
	mode := byte(readHeader)
	if want != (ota.Signed{}) {
		mode = readBundle
	}
	if _, err := pipe.Write([]byte{mode}); err != nil {
		return ota.Signed{}, "", ota.ErrUnavailable
	}
	var size int64
	if binary.Read(pipe, binary.BigEndian, &size) != nil {
		return ota.Signed{}, "", ota.ErrUnavailable
	}
	if mode == readBundle {
		path, err := ota.DownloadBundle(ctx, pipe, size, want, dir, progress)
		return want, path, err
	}
	s, err := ota.CheckBundle(ctx, pipe, size)
	if err != nil || ota.Verify(s, ota.Windows) != nil {
		return ota.Signed{}, "", ota.ErrInvalid
	}
	var extra [1]byte
	if n, err := pipe.Read(extra[:]); n != 0 || err != io.EOF {
		return ota.Signed{}, "", ota.ErrInvalid
	}
	return s, "", nil
}

// Elevated is for explicit user actions only. The cache and all temporary
// output stay with the original account. No local path crosses elevation.
func Elevated(ctx context.Context, hwnd uintptr, want ota.Signed, dir string, progress func(int64, int64)) (ota.Signed, string, error) {
	if err := ctx.Err(); err != nil {
		return ota.Signed{}, "", err
	}
	if want != (ota.Signed{}) {
		if ota.Verify(want, ota.Windows) != nil || want.Manifest.Rollback {
			return ota.Signed{}, "", ota.ErrInvalid
		}
		cache, err := winlocal.PinDirectory(dir)
		if err != nil {
			return ota.Signed{}, "", ota.ErrUnavailable
		}
		defer cache.Close()
	}
	exe, err := os.Executable()
	if err != nil {
		return ota.Signed{}, "", ota.ErrUnavailable
	}
	guard, err := winlocal.PinDirectory(filepath.Dir(exe))
	if err != nil {
		return ota.Signed{}, "", ota.ErrUnavailable
	}
	defer guard.Close()
	image, err := winlocal.OpenLocked(exe)
	if err != nil {
		return ota.Signed{}, "", ota.ErrUnavailable
	}
	defer image.Close()
	name := bridgeName()
	h, err := listenBridge(name)
	if err != nil {
		return ota.Signed{}, "", ota.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, bridgeLimit)
	defer cancel()
	joining, stopJoin := context.WithCancel(ctx)
	defer stopJoin()
	var peer uint32
	var got ota.Signed
	var path string
	var transferErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		peer, transferErr = acceptBridge(joining, h)
		if transferErr != nil {
			windows.CloseHandle(h)
			return
		}
		pipe := os.NewFile(uintptr(h), "local-update")
		defer pipe.Close()
		stop := context.AfterFunc(ctx, func() { pipe.Close() })
		defer stop()
		got, path, transferErr = readBridge(ctx, pipe, want, dir, progress)
	}()
	code, launchErr := winelevate.Run(hwnd, exe, windows.ComposeCommandLine([]string{bridgeSwitch, name}), nil)
	stopJoin()
	if launchErr != nil || code == 0 || code >= bridgeUnavailable {
		cancel()
	}
	<-done
	// A forged pipe response, even a correctly signed old bundle, is never
	// accepted unless it came from the helper Windows launched for this click.
	err = bridgeResult(ctx, code, peer, launchErr, transferErr)
	if err == nil {
		return got, path, nil
	}
	if path != "" {
		_ = os.Remove(path)
	}
	return ota.Signed{}, "", err
}

func bridgeResult(ctx context.Context, code, peer uint32, launchErr, transferErr error) error {
	switch {
	case errors.Is(launchErr, context.Canceled):
		return context.Canceled
	case launchErr != nil:
		return ota.ErrUnavailable
	case code == bridgeEmpty:
		return ota.ErrNoUpdate
	case code == bridgeInvalid || code == peer && errors.Is(transferErr, ota.ErrInvalid):
		return ota.ErrInvalid
	case code != 0 && code < bridgeUnavailable && code == peer && ctx.Err() == nil && transferErr == nil:
		return nil
	}
	return ota.ErrUnavailable
}

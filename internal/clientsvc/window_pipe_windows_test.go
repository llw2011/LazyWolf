package clientsvc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"lazywolf/internal/client"
	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
)

func TestWindowRowsHaveNoListenerOrLocalURL(t *testing.T) {
	s := sampleDesktopStatus()
	win := client.LaunchService{ID: strings.Repeat("b", 32), Name: "书架", Kind: "browser", Protocol: "window"}
	s.Launch = append(s.Launch, win)
	if rows := launchRows(s); len(rows) != 2 || !rows.validFor(1) || rows.validFor(0) {
		t.Fatal("mixed launcher lost port ownership check")
	}
	s.Forwards = nil
	s.Launch = s.Launch[1:]
	dir := t.TempDir()
	newJournal(dir).observe(s)
	c, ok := readStatus(dir)
	if !ok || c.Launch == nil || c.Forwards != 0 || !ownedListeners(1, c.Launch.services()) || !c.Launch.services()[0].IsWindow() {
		t.Fatal("missing isolated window")
	}
	for _, edit := range []func(*client.LaunchService){
		func(v *client.LaunchService) { v.Protocol = "tcp" },
		func(v *client.LaunchService) { v.LocalAddress = "127.0.0.1:80" },
		func(v *client.LaunchService) { v.ID = "svc_0123456789abcdef" },
		func(v *client.LaunchService) { v.Kind = "http" },
	} {
		s.Launch[0] = win
		edit(&s.Launch[0])
		if launchRows(s) != nil {
			t.Fatal("mixed window row accepted")
		}
	}
}

func TestWindowPipeSecurity(t *testing.T) {
	worker := "S-1-5-80-1-2-3-4-5"
	user := "S-1-5-21-1-2-3-1001"
	sid, err := windows.StringToSid(worker)
	if err != nil {
		t.Fatal(err)
	}
	for _, sddl := range []string{stateSDDL(worker, user), strings.Replace(stateSDDL(worker, user), "GRGX", "GA", 1), stateSDDL(worker, user) + "(A;;GR;;;WD)"} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		got, err := controllerSID(sd, sid)
		if (err == nil && got == user) != (sddl == stateSDDL(worker, user)) {
			t.Fatal("unexpected pipe access")
		}
	}
	if viewerRights&windows.FILE_APPEND_DATA != 0 {
		t.Fatal("client may create pipe instances")
	}
}

func TestWindowPipeViewChecks(t *testing.T) {
	s := desktop.Service{ID: strings.Repeat("a", 32), Kind: "browser", Name: "书架", Protocol: "window"}
	view := DesktopView{PID: 100, Phase: "已连接", Profile: strings.Repeat("b", 64), Services: []desktop.Service{s}}
	check := func(v DesktopView, readErr, want error) {
		t.Helper()
		if err := checkWindowView(v, readErr, view.Profile, view.PID, s); !errors.Is(err, want) {
			t.Fatalf("view check: got %v, want %v", err, want)
		}
	}
	check(view, nil, nil)
	check(view, errDesktop, devicecatalog.ErrUnavailable)
	v := view
	v.Phase = "正在重新连接"
	check(v, nil, devicecatalog.ErrUnavailable)
	v = view
	v.NeedsUpdate = true
	check(v, nil, devicecatalog.ErrUnsupported)
	v = view
	v.PID++
	check(v, nil, devicecatalog.ErrAuth)
	v = view
	v.Profile = strings.Repeat("c", 64)
	check(v, nil, devicecatalog.ErrAuth)
	v = view
	v.Services = nil
	check(v, nil, devicecatalog.ErrAuth)
}

func TestWindowPipeResultCodes(t *testing.T) {
	want := []error{
		nil, devicecatalog.ErrAuth, devicecatalog.ErrWindowBusy, devicecatalog.ErrThrottled, devicecatalog.ErrUnavailable,
		context.DeadlineExceeded, devicecatalog.ErrUnsupported, devicecatalog.ErrReply,
	}
	for i, cause := range want {
		if i >= len(windowResults) || windowResults[i] != cause || windowResultCode(cause) != byte(i) {
			t.Fatalf("changed status code %d", i)
		}
	}
	if windowResultCode(errors.New("unclassified")) != 4 ||
		windowResultCode(fmt.Errorf("network: %w", os.ErrDeadlineExceeded)) != 5 {
		t.Fatal("unexpected fallback or wrapped timeout code")
	}
}

type testWindowConn struct{ net.Conn }

func (s testWindowConn) ReadMessage() ([]byte, error) {
	return readFrame(s, devicecatalog.WindowImageMax)
}
func (s testWindowConn) WriteMessage(p []byte) error {
	return writeFrame(s, p, devicecatalog.WindowInputMax)
}

func startTestWindowPipe(t *testing.T, parent context.Context, dialTimeout time.Duration, open windowOpen) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%s.test.%d", windowPipe(uint32(os.Getpid())), time.Now().UnixNano())
	user := u.User.Sid.String()
	// Give the process only viewer rights through the client ACE.
	b, err := listenWindowPipe(name, "S-1-5-18", user)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.serve(ctx, dialTimeout, open)
	}()
	t.Cleanup(func() { cancel(); <-done; b.close() })
	return name
}

func TestManagedWindowPipeCancelWaiting(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 6*time.Second)
	defer stop()
	name := startTestWindowPipe(t, ctx, 5*time.Second, func(context.Context, string, devicecatalog.WindowSize) (client.WindowStream, error) {
		return nil, devicecatalog.ErrUnsupported
	})
	pid := uint32(os.Getpid())
	canceled, back := context.WithCancel(ctx)
	back()
	if f, err := connectViewer(canceled, name, pid); f != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled request opened a pipe: %v", err)
	}
	held, err := connectViewer(ctx, name, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	// Release the only instance as the waiting request expires. A stale
	// waiter must not take the handle away from the next live request.
	waiting, expire := context.WithTimeout(ctx, 30*time.Millisecond)
	defer expire()
	context.AfterFunc(waiting, func() { _ = held.Close() })
	if f, err := connectViewer(waiting, name, pid); f != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled waiter opened a pipe: %v", err)
	}
	f, err := connectViewer(ctx, name, pid)
	if err != nil {
		t.Fatal(err)
	}
	size := devicecatalog.WindowSize{Width: 960, Height: 600}
	if _, err := requestWindow(ctx, f, strings.Repeat("a", 32), size); !errors.Is(err, devicecatalog.ErrUnsupported) {
		t.Fatalf("fresh request after canceled waiter: %v", err)
	}
}

func TestManagedWindowPipeDialTimeoutReply(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 6*time.Second)
	defer stop()
	name := startTestWindowPipe(t, ctx, 30*time.Millisecond, func(dial context.Context, _ string, _ devicecatalog.WindowSize) (client.WindowStream, error) {
		<-dial.Done()
		return nil, dial.Err()
	})
	f, err := connectViewer(ctx, name, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	size := devicecatalog.WindowSize{Width: 960, Height: 600}
	if _, err := requestWindow(ctx, f, strings.Repeat("a", 32), size); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("dial timeout was not delivered over the live pipe: %v", err)
	}
}

func TestManagedWindowPipe(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	id := strings.Repeat("a", 32)
	size := devicecatalog.WindowSize{Width: 960, Height: 600}
	remote, viewer := net.Pipe()
	defer remote.Close()
	defer viewer.Close()
	_ = remote.SetDeadline(time.Now().Add(5 * time.Second))
	name := startTestWindowPipe(t, ctx, 5*time.Second, func(_ context.Context, key string, v devicecatalog.WindowSize) (client.WindowStream, error) {
		if key != id || size != v {
			return nil, devicecatalog.ErrAuth
		}
		return testWindowConn{viewer}, nil
	})
	f, err := connectViewer(ctx, name, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	stream, err := requestWindow(ctx, f, id, size)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	image := bytes.Repeat([]byte{9}, 150000)
	go func() { _ = writeFrame(remote, image, devicecatalog.WindowImageMax) }()
	if got, err := stream.ReadMessage(); err != nil || !bytes.Equal(got, image) {
		t.Fatalf("frame failed: %v", err)
	}
	input := []byte(`{"kind":"text","text":"海边"}`)
	if err := stream.WriteMessage(input); err != nil {
		t.Fatal(err)
	}
	if got, err := readFrame(remote, devicecatalog.WindowInputMax); err != nil || !bytes.Equal(got, input) {
		t.Fatalf("input failed: %v", err)
	}
	if err := stream.WriteMessage([]byte(`{"kind":"navigate","url":"https://example.invalid"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := readFrame(remote, devicecatalog.WindowInputMax); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("invalid input was not rejected immediately")
	}
	if _, err := stream.ReadMessage(); err == nil || ctx.Err() != nil {
		t.Fatal("bridge did not release")
	}
	// Keep the first handle open and verify the same server can serve again.
	second, err := connectViewer(ctx, name, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := requestWindow(ctx, second, strings.Repeat("b", 32), size); !errors.Is(err, devicecatalog.ErrAuth) {
		t.Fatalf("wrong failure on second request: %v", err)
	}
}

func TestManagedWindowPipeCancelDuringOpen(t *testing.T) {
	t.Run("before input", func(t *testing.T) { testCancelViewerOpen(t, false) })
	t.Run("after early frame", func(t *testing.T) { testCancelViewerOpen(t, true) })
}

func testCancelViewerOpen(t *testing.T, early bool) {
	ctx, stop := context.WithTimeout(t.Context(), 6*time.Second)
	defer stop()
	first, second := strings.Repeat("a", 32), strings.Repeat("b", 32)
	size := devicecatalog.WindowSize{Width: 960, Height: 600}
	remote, viewer := net.Pipe()
	defer remote.Close()
	defer viewer.Close()
	entered, aborted := make(chan struct{}), make(chan struct{})
	name := startTestWindowPipe(t, ctx, 5*time.Second, func(dial context.Context, key string, v devicecatalog.WindowSize) (client.WindowStream, error) {
		if key == first {
			close(entered)
			<-dial.Done()
			close(aborted)
			return nil, dial.Err()
		}
		if key != second || v != size {
			return nil, devicecatalog.ErrAuth
		}
		return testWindowConn{viewer}, nil
	})
	pid := uint32(os.Getpid())
	f, err := connectViewer(ctx, name, pid)
	if err != nil {
		t.Fatal(err)
	}
	opening, back := context.WithCancel(ctx)
	defer back()
	result := make(chan error, 1)
	go func() {
		s, err := requestWindow(opening, f, first, size)
		if s != nil {
			_ = s.Close()
		}
		result <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first dial did not start")
	}
	if early {
		if err := writeFrame(f, []byte(`{"kind":"backspace"}`), devicecatalog.WindowInputMax); err != nil {
			t.Fatal(err)
		}
	}
	back()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("canceled request succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled viewer did not close")
	}
	// Reopen immediately, without waiting for the old server-side dial.
	next, err := connectViewer(ctx, name, pid)
	if err != nil {
		t.Fatalf("reopen after Back: %v", err)
	}
	stream, err := requestWindow(ctx, next, second, size)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	select {
	case <-aborted:
	default:
		t.Fatal("old dial still active")
	}
	image := []byte("second window")
	go func() { _ = writeFrame(remote, image, devicecatalog.WindowImageMax) }()
	if got, err := stream.ReadMessage(); err != nil || !bytes.Equal(got, image) {
		t.Fatalf("reopened frame: %v", err)
	}
}

func TestManagedWindowPipeEarlyInput(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 6*time.Second)
	defer stop()
	remote, viewer := net.Pipe()
	defer remote.Close()
	defer viewer.Close()
	_ = remote.SetDeadline(time.Now().Add(5 * time.Second))
	entered, proceed := make(chan struct{}), make(chan struct{})
	name := startTestWindowPipe(t, ctx, 5*time.Second, func(dial context.Context, _ string, _ devicecatalog.WindowSize) (client.WindowStream, error) {
		close(entered)
		select {
		case <-proceed:
			return testWindowConn{viewer}, nil
		case <-dial.Done():
			return nil, dial.Err()
		}
	})
	f, err := connectViewer(ctx, name, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	first := []byte(`{"kind":"text","text":"海边"}`)
	second := []byte(`{"kind":"backspace"}`)
	var frames bytes.Buffer
	for _, input := range [][]byte{first, second} {
		if err := writeFrame(&frames, input, devicecatalog.WindowInputMax); err != nil {
			t.Fatal(err)
		}
	}
	// Queue one whole gesture and half the next header before the reply.
	split := 4 + len(first) + 2
	written := make(chan error, 1)
	go func() {
		defer close(proceed)
		select {
		case <-entered:
			_, err := f.Write(frames.Bytes()[:split])
			written <- err
		case <-ctx.Done():
			written <- ctx.Err()
		}
	}()
	size := devicecatalog.WindowSize{Width: 960, Height: 600}
	stream, err := requestWindow(ctx, f, strings.Repeat("a", 32), size)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(frames.Bytes()[split:]); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{first, second} {
		if got, err := readFrame(remote, devicecatalog.WindowInputMax); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("input reordered or dropped: %v", err)
		}
	}
}

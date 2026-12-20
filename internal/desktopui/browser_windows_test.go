package desktopui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	imgcolor "image/color"
	"image/png"
	"io"
	"strings"
	"testing"
	"time"
	"unsafe"

	"lazywolf/internal/client"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
)

func TestBrowserFrameAndPointer(t *testing.T) {
	for _, area := range []rect{{}, {0, 0, 3840, 2160}, {0, 0, 1080, 3840}, {0, 0, 320, 10000}} {
		if size := browserSize(area); !size.Valid() {
			t.Fatalf("bad viewport %v for %v", size, area)
		}
	}
	size := devicecatalog.WindowSize{Width: 640, Height: 480}
	area := rect{10, 30, 810, 510}
	if bounds := browserBounds(area, size); bounds != (rect{90, 30, 730, 510}) {
		t.Fatal(bounds)
	}
	for _, p := range []point{{89, 30}, {90, 29}, {730, 30}, {90, 510}} {
		if _, ok := browserGesture(area, size, p, 0); ok {
			t.Fatalf("letterbox forwarded as click %v", p)
		}
	}
	if in, ok := browserGesture(area, size, point{90, 30}, 0); !ok || in != (devicecatalog.WindowInput{Kind: "tap"}) {
		t.Fatalf("lost origin %v", in)
	}
	if in, ok := browserGesture(rect{0, 0, 320, 320}, size, point{160, 160}, -120); !ok ||
		in != (devicecatalog.WindowInput{Kind: "scroll", X: 320, Y: 240, Delta: -120}) {
		t.Fatalf("scaled wheel %v", in)
	}
	data := browserTestFrame(t, size, 77)
	buf, dynamic, err := decodeBrowserFrame(append([]byte{devicecatalog.WindowUpdate}, data...), size)
	if err != nil || !dynamic || len(buf) != size.Width*size.Height*4 || !bytes.Equal(buf[:4], []byte{77, 2, 1, 255}) {
		t.Fatalf("bad frame conversion %v", err)
	}
	for _, bad := range [][]byte{nil, {devicecatalog.WindowUpdate}, data[:len(data)-1], append(data, 0)} {
		if _, _, err := decodeBrowserFrame(bad, size); err == nil {
			t.Fatal("malformed PNG accepted")
		}
	}
	size.Width++
	if _, _, err := decodeBrowserFrame(data, size); err == nil {
		t.Fatal("accepted a different frame size")
	}
}

func TestBrowserErrorExplainsStageWithoutPrivateData(t *testing.T) {
	for _, tc := range []struct {
		err               error
		connected, opened bool
		want              string
	}{
		{devicecatalog.ErrAuth, false, false, "授权"},
		{devicecatalog.ErrWindowBusy, false, false, "使用中"},
		{devicecatalog.ErrThrottled, false, false, "频繁"},
		{devicecatalog.ErrUnavailable, false, false, "暂不可用"},
		{devicecatalog.ErrUnsupported, false, false, "不支持"},
		{devicecatalog.ErrReply, true, false, "数据"},
		{errBrowserDisplay, true, false, "这台电脑"},
		{errBrowserInput, true, true, "发送"},
		{context.DeadlineExceeded, true, true, "超时"},
		{io.EOF, false, false, "建立"},
		{io.EOF, true, false, "管理 → 检查网页"},
		{io.EOF, true, true, "中断"},
	} {
		for _, kind := range []string{"browser", "dashboard"} {
			v := browserView{service: desktop.Service{Kind: kind}}
			got := v.browserError(fmt.Errorf("secret: %w", tc.err), tc.connected, tc.opened)
			if strings.Contains(got, "secret") || !strings.Contains(got, tc.want) || kind == "dashboard" && strings.Contains(got, "浏览器") {
				t.Fatalf("unexpected %s error %q, want %q", kind, got, tc.want)
			}
		}
	}
}

func browserTestFrame(t *testing.T, size devicecatalog.WindowSize, blue byte) []byte {
	t.Helper()
	im := image.NewRGBA(image.Rect(0, 0, size.Width, size.Height))
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			im.SetRGBA(x, y, imgcolor.RGBA{R: 1, G: 2, B: blue, A: 255})
		}
	}
	var data bytes.Buffer
	if err := png.Encode(&data, im); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

// Exercise the actual Win32 paint path against an 8x8 in-memory
// sample of the synthetic page. No window is shown and no image is saved.
func checkBrowserPaint(a *application) error {
	dc, _, _ := createCompatibleDC.Call(0)
	if dc == 0 {
		return errors.New("no paint context")
	}
	defer deleteDC.Call(dc)
	info := bitmapInfo{size: 40, width: 8, height: -8, planes: 1, bitCount: 32}
	var pixels unsafe.Pointer
	bitmap, _, _ := gdi.NewProc("CreateDIBSection").Call(dc, uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bitmap == 0 {
		return errors.New("no paint buffer")
	}
	defer deleteObject.Call(bitmap)
	old, _, _ := selectObject.Call(dc, bitmap)
	defer selectObject.Call(dc, old)
	w, h := a.width, a.height
	defer func() { a.width, a.height = w, h }()
	src := unsafe.Slice((*byte)(pixels), 8*8*4)
	for _, scale := range []int32{1, 2} {
		a.width, a.height = 32+(w-32)/scale, 120+(h-120)/scale
		b := browserBounds(a.browserArea(), a.viewer.size)
		clear(src)
		saved, _, _ := gdi.NewProc("SaveDC").Call(dc)
		gdi.NewProc("SetViewportOrgEx").Call(dc, signed(2-b.left), signed(2-b.top), 0)
		a.paintContents(dc)
		gdi.NewProc("RestoreDC").Call(dc, saved)
		gdi.NewProc("GdiFlush").Call()
		at := (8*4 + 4) * 4
		if !bytes.Equal(src[at:at+3], a.viewer.pixels[:3]) || bytes.Equal(src[:3], a.viewer.pixels[:3]) {
			return fmt.Errorf("GDI did not draw synthetic frame at scale 1/%d. got %v want %v b=%v size=%v", scale, src[at:at+3], a.viewer.pixels[:3], b, a.viewer.size)
		}
	}
	return nil
}

type testBrowserStream struct {
	frames, inputs chan []byte
	closed         chan struct{}
}

func (s *testBrowserStream) Close() error { close(s.closed); return nil }
func (s *testBrowserStream) ReadMessage() ([]byte, error) {
	select {
	case b, ok := <-s.frames:
		if !ok {
			return nil, io.EOF
		}
		return b, nil
	case <-s.closed:
		return nil, io.EOF
	}
}
func (s *testBrowserStream) WriteMessage(data []byte) error {
	s.inputs <- bytes.Clone(data)
	return nil
}

func (a *application) startBrowser(s desktop.Service, dial browserDial) {
	a.startWindowView(s, false, dial)
}

func awaitBrowser(a *application, v *browserView, ready func() bool) bool {
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		dispatchWindow(a.hwnd, wmUpdate, 0, 0)
		if a.viewer != v || a.page != "browser" && (!v.preview || a.page != "home") {
			return false
		}
		if ready() {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

func TestHiddenDesktopBrowserFailures(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		s := desktop.Service{ID: strings.Repeat("a", 32), Kind: "browser", Name: "书架", Protocol: "window"}
		snapshot := desktop.Snapshot{Revision: 100, Active: "home", Selected: "home", State: desktop.StateConnected,
			Profiles: []desktop.ProfileSummary{{Name: "home"}}, Services: []desktop.Service{s}}
		a.apply(snapshot)
		visible := func(id int) bool {
			style, _, _ := user.NewProc("GetWindowLongW").Call(a.controls[id], ^uintptr(15))
			return style&0x10000000 != 0
		}
		failed := func(v *browserView, reason string) bool {
			return awaitBrowser(a, v, func() bool {
				_, detail := a.browserFeedback()
				return v.failed() && strings.Contains(detail, reason)
			}) &&
				v.ctx.Err() != nil && v.stream == nil && v.wait == nil && v.pixels == nil && v.dc == 0 &&
				v.bitmap == 0 && v.scroll == (devicecatalog.WindowInput{}) && a.browserText().Text == "" &&
				visible(idBack) && visible(idBrowserRetry) && !visible(idBrowserText) && !visible(idBrowserInsert) &&
				!visible(idBrowserDelete) && !enabledNow(a.controls[idBrowserText])
		}
		a.startBrowser(s, func(context.Context, devicecatalog.WindowSize) (client.WindowStream, error) {
			return nil, devicecatalog.ErrWindowBusy
		})
		first := a.viewer
		if !failed(first, "使用中") || !enabledNow(a.controls[idBrowserRetry]) || a.primaryAction(0) != idBrowserRetry ||
			a.primaryAction(idBack) != idBack {
			return errors.New("a rejected dial did not keep a retryable explanation")
		}
		if err := capture(a, "desktop-browser-failure"); err != nil {
			return err
		}
		// The cached row still exists. The real controller has no active
		// tunnel and must reject the new request instead of replaying a dial.
		a.command(idBrowserRetry, 0)
		if a.viewer == nil || a.viewer == first || !failed(a.viewer, "授权") {
			return errors.New("retry did not validate a new viewer against the controller")
		}
		a.command(2, 0)
		if a.viewer != nil || a.page != "home" || visible(idBrowserRetry) {
			return errors.New("Escape did not leave the failed browser")
		}
		for _, beforeFrame := range []bool{true, false} {
			stream := &testBrowserStream{make(chan []byte, 1), make(chan []byte, 1), make(chan struct{})}
			a.startBrowser(s, func(context.Context, devicecatalog.WindowSize) (client.WindowStream, error) { return stream, nil })
			v := a.viewer
			reason := "未收到网页画面"
			if !beforeFrame {
				stream.frames <- browserTestFrame(t, v.size, 32)
				if !awaitBrowser(a, v, func() bool { return v.stream != nil }) {
					return errors.New("could not display the synthetic page")
				}
				setText(a.controls[idBrowserText], "未发送")
				reason = "中断"
			}
			close(stream.frames)
			if !failed(v, reason) || !enabledNow(a.controls[idBrowserRetry]) {
				return errors.New("stream interruption did not clear the page or explain the failure")
			}
			a.command(idBack, 0)
		}

		// A service restart between the error and a retry invalidates the
		// original activation, even if the new list contains the same row.
		background := clientsvc.DesktopView{Profile: "test-profile", PID: 12, Phase: "已连接", Services: []desktop.Service{s}}
		a.attachBackground(background.Profile)
		a.startup.read = func() (clientsvc.DesktopView, error) { return background, nil }
		a.apply(snapshot)
		stream := &testBrowserStream{make(chan []byte), make(chan []byte), make(chan struct{})}
		a.startBrowser(s, func(context.Context, devicecatalog.WindowSize) (client.WindowStream, error) { return stream, nil })
		interrupted := a.viewer
		background.Phase = "已断开"
		a.apply(snapshot)
		if !failed(interrupted, "中断") || enabledNow(a.controls[idBrowserRetry]) {
			return errors.New("disconnected browser still allowed retry")
		}
		background.Phase = "已连接"
		a.apply(snapshot)
		heading, _ := a.browserFeedback()
		if heading != "连接已恢复" || !failed(interrupted, "重试") || !enabledNow(a.controls[idBrowserRetry]) {
			return errors.New("same service recovered without a fresh retry prompt")
		}
		a.startBrowser(s, func(context.Context, devicecatalog.WindowSize) (client.WindowStream, error) {
			return nil, context.DeadlineExceeded
		})
		v := a.viewer
		if !failed(v, "超时") || !enabledNow(a.controls[idBrowserRetry]) {
			return errors.New("expected retry after timeout")
		}
		background.Phase = "已断开"
		a.apply(snapshot)
		background.Phase = "已连接"
		a.apply(snapshot)
		if heading, detail := a.browserFeedback(); heading != "连接已恢复" || !strings.Contains(detail, "超时") {
			return errors.New("connection recovery hid the preceding browser error")
		}
		background.PID++
		a.command(idBrowserRetry, 0)
		if !failed(v, "切换") || enabledNow(a.controls[idBrowserRetry]) {
			return errors.New("retry followed a changed service activation")
		}
		background.Phase = "已断开"
		a.apply(snapshot)
		if !failed(v, "中断") || enabledNow(a.controls[idBrowserRetry]) {
			return errors.New("disconnect did not keep a disabled reason on screen")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHiddenDesktopBrowserLifecycle(t *testing.T) {
	err := run(t.TempDir(), true, func(a *application) error {
		s := desktop.Service{ID: strings.Repeat("a", 32), Kind: "browser", Name: "书架", Protocol: "window"}
		snapshot := desktop.Snapshot{Revision: 100, Active: "home", Selected: "home", State: desktop.StateConnected,
			Profiles: []desktop.ProfileSummary{{Name: "home"}}, Services: []desktop.Service{s}}
		a.apply(snapshot)
		if textOf(a.controls[idOpen], 64) != "打开「书架」" || enabledNow(a.controls[idCopy]) || serviceHint(s, nil) != "家里的浏览器" {
			return errors.New("a browser should open directly without exposing a local address")
		}
		if err := capture(a, "desktop-browser-entry"); err != nil {
			return err
		}
		// No real tunnel exists. Going back before the asynchronous rejection
		// must keep the next, synthetic viewer safe from that stale callback.
		a.command(idOpen, 0)
		if a.page != "browser" || a.viewer == nil {
			return errors.New("open button did not enter the built-in browser")
		}
		previous := a.viewer
		a.command(idBack, 0)
		if a.page != "home" || a.viewer != nil || previous.ctx.Err() == nil {
			return errors.New("back did not cancel the first viewer")
		}
		stream := &testBrowserStream{make(chan []byte, 4), make(chan []byte, 4), make(chan struct{})}
		a.startBrowser(s, func(context.Context, devicecatalog.WindowSize) (client.WindowStream, error) { return stream, nil })
		v := a.viewer
		if v == nil || enabledNow(a.controls[idBrowserText]) || !enabledNow(a.controls[idBack]) {
			return errors.New("browser loading controls")
		}
		deliver := func(data []byte, blue byte) bool {
			stream.frames <- data
			return awaitBrowser(a, v, func() bool { return len(v.pixels) > 0 && v.pixels[0] == blue })
		}
		frame := browserTestFrame(t, v.size, 127)
		if !deliver(frame, 127) || !enabledNow(a.controls[idBrowserText]) || enabledNow(a.controls[idBrowserInsert]) {
			return errors.New("first frame controls")
		}
		if err := checkBrowserPaint(a); err != nil {
			return err
		}
		setText(a.controls[idBrowserText], strings.Repeat("字", 257))
		if enabledNow(a.controls[idBrowserInsert]) {
			return errors.New("oversized text was not rejected")
		}
		setText(a.controls[idBrowserText], "海边")
		a.command(a.primaryAction(idBrowserText), 0)
		select {
		case data := <-stream.inputs:
			if in, err := devicecatalog.DecodeWindowInput(data, v.size); err != nil || in.Text != "海边" || a.browserText().Text != "" {
				return errors.New("Chinese text was not sent and cleared")
			}
		case <-time.After(time.Second):
			return errors.New("no input received")
		}
		if !deliver(append([]byte{devicecatalog.WindowUpdate}, browserTestFrame(t, v.size, 2)...), 2) ||
			enabledNow(a.controls[idBrowserDelete]) || a.sendBrowser(devicecatalog.WindowInput{Kind: "tap"}) {
			return errors.New("dynamic frame acknowledged pending text")
		}
		if !deliver(frame, 127) || !enabledNow(a.controls[idBrowserDelete]) {
			return errors.New("action reply did not reenable controls")
		}
		a.command(idBrowserDelete, 0)
		select {
		case data := <-stream.inputs:
			if in, err := devicecatalog.DecodeWindowInput(data, v.size); err != nil || in.Kind != "backspace" {
				return errors.New("wrong input or repeated text after acknowledgement")
			}
		case <-time.After(time.Second):
			return errors.New("no backspace received")
		}
		setText(a.controls[idBrowserText], "不发送")
		a.sendBrowser(devicecatalog.WindowInput{Kind: "scroll", Delta: 120})
		snapshot.Revision++
		snapshot.Services = nil
		a.apply(snapshot)
		a.command(idBrowserRetry, 0)
		_, detail := a.browserFeedback()
		if a.viewer != v || a.page != "browser" || !strings.Contains(detail, "授权") || enabledNow(a.controls[idBrowserRetry]) ||
			v.ctx.Err() == nil || v.stream != nil || v.wait != nil || v.scroll.Delta != 0 || v.pixels != nil || a.browserText().Text != "" {
			return errors.New("revocation left viewer state behind")
		}
		select {
		case <-stream.closed:
		case <-time.After(time.Second):
			return errors.New("revocation did not close the stream")
		}
		dispatchWindow(a.hwnd, wmUpdate, 0, 0)
		if _, detail := a.browserFeedback(); !strings.Contains(detail, "授权") || v.failure != "" {
			return errors.New("late stream error replaced the revocation reason")
		}
		a.command(idBack, 0)
		if a.viewer != nil || a.page != "home" {
			return errors.New("back did not leave the withdrawn browser")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestBrowserReportsDeviceAndAppDenialsSeparately(t *testing.T) {
	a := application{viewer: &browserView{profile: "home", interrupted: true}}
	a.snapshot = desktop.Snapshot{Selected: "home", State: desktop.StateRevoked}
	if _, detail := a.browserFeedback(); !strings.Contains(detail, "设备授权无效") || a.canRetryBrowser() {
		t.Fatal("browser suggested reconnecting a device with invalid access")
	}
	a.snapshot.State = desktop.StateConnected
	if _, detail := a.browserFeedback(); !strings.Contains(detail, "应用列表") || a.canRetryBrowser() {
		t.Fatal("a single missing grant was confused with device denial")
	}
}

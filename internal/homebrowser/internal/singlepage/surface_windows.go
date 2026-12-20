//go:build windows

package singlepage

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"os"
	"time"

	"lazywolf/internal/homebrowser"
)

const isolatedURL = "https://window.invalid/"

// WebRTC sockets do not use ordinary Fetch. Remove handles before
// page code runs, in addition to the browser's no-direct-UDP policy.
const restrict = `for (const key of ["RTCPeerConnection","webkitRTCPeerConnection","RTCIceTransport","WebTransport","WebSocket","SharedWorker","Worker","showOpenFilePicker","showDirectoryPicker","showSaveFilePicker"]) {
    Object.defineProperty(globalThis,key,{value:undefined,writable:false,configurable:false});
 }
 Object.defineProperty(Document.prototype,"execCommand",{value:undefined,writable:false,configurable:false});`

// Some Chromium versions isolate opaque sandbox documents into another
// process. srcdoc can be attached after it started, so restrictions are
// also part of the immutable document prefix independent of CDP timing.
func (p *pipe) attachSubframe(m response) error {
	var event struct {
		SessionID  string
		TargetInfo struct{ Type string }
	}
	if m.Session != p.target || p.subtarget != "" || json.Unmarshal(m.Params, &event) != nil || event.SessionID == "" || event.TargetInfo.Type != "iframe" {
		return errors.New("singlepage: unexpected browser target")
	}
	p.subtarget = event.SessionID
	if p.dynamic != nil {
		if err := p.watch(p.subtarget); err != nil {
			return err
		}
	}
	for _, cmd := range []struct {
		method string
		args   obj
	}{
		{"Page.enable", nil},
		{"Page.setInterceptFileChooserDialog", obj{"enabled": true, "cancel": true}},
		{"Page.addScriptToEvaluateOnNewDocument", obj{"source": restrict}},
		{"Fetch.enable", obj{"patterns": []obj{{"urlPattern": "*"}}}},
		{"Runtime.runIfWaitingForDebugger", nil},
	} {
		if _, err := p.send(p.subtarget, cmd.method, cmd.args); err != nil {
			return err
		}
	}
	return nil
}

type Surface struct {
	child  string
	loader string
	*pipe
	v homebrowser.Viewport
}

func Open(ctx context.Context, v homebrowser.Viewport, page []byte) (*Surface, error) {
	return open(ctx, v, page, nil)
}

func open(ctx context.Context, v homebrowser.Viewport, page []byte, dynamic *livePage) (*Surface, error) {
	if ctx == nil || len(page) == 0 || len(page) > 1<<20 || !v.Valid() {
		return nil, homebrowser.ErrInvalidSession
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	channel, err := launch(ctx)
	if err != nil {
		return nil, err
	}
	s := &Surface{pipe: channel, v: v}
	if dynamic != nil {
		channel.dynamic = dynamic
		dynamic.workers.Add(1)
		go dynamic.read(channel)
	}
	// Only the trusted wrapper is top-level. The supplied source lives in a
	// unique opaque origin without top navigation, forms, popups or downloads.
	const wrapper = `<!doctype html><meta charset=utf-8><meta name="viewport" content="width=device-width,initial-scale=1"><style>html,body,iframe{margin:0;border:0;width:100%;height:100%;display:block;overflow:hidden}</style><iframe sandbox="allow-scripts" referrerpolicy="no-referrer" `
	prefix := restrict
	if dynamic != nil && dynamic.dashboard {
		prefix += observeChart
	}
	content := `<!doctype html><meta http-equiv="Content-Security-Policy" content="frame-src 'none'; child-src 'none'"><script>` + prefix + "</script>" + string(page)
	if dynamic != nil {
		// Chromium may start parsing srcdoc before an isolated frame has
		// attached. A real navigation waits for Fetch before parsing scripts.
		s.document = []byte(wrapper + `src="` + html.EscapeString(dynamic.documentURL) + `"></iframe>`)
		dynamic.document = []byte(content)
	} else {
		s.document = []byte(wrapper + `srcdoc="` + html.EscapeString(content) + `"></iframe>`)
	}
	defer func() { clear(s.document); s.document = nil }()
	defer s.bound(ctx)()
	if err := s.initialize(); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

// A non-responsive page must not keep the renderer alive until the entire
// remote session expires. Cancelling a command retires the whole window.
func (s *Surface) bound(ctx context.Context) func() {
	stop := context.AfterFunc(ctx, func() { _ = s.close() })
	timer := time.AfterFunc(12*time.Second, func() { _ = s.close() })
	return func() { timer.Stop(); stop() }
}

func (s *Surface) Close() error {
	s.stop()
	return s.close()
}

// Supply one immutable page. No network fallback or caller-defined URL.
func (p *pipe) fulfill(session string, raw json.RawMessage) error {
	var paused struct {
		RequestID, ResourceType string
		Request                 struct{ URL, Method string }
	}
	if json.Unmarshal(raw, &paused) != nil || paused.RequestID == "" {
		return errBrowser
	}
	if p.dynamic != nil && paused.ResourceType != "Document" {
		return p.resource(session, paused.RequestID, paused.Request.Method, paused.Request.URL, paused.ResourceType)
	}
	policy := "default-src 'none'; frame-src 'self'; worker-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	var doc []byte
	switch {
	case session == p.target && paused.ResourceType == "Document" && len(p.document) > 0 && paused.Request.URL == isolatedURL && paused.Request.Method == "GET":
		doc, p.document = p.document, nil
	case p.dynamic != nil && len(p.document) == 0 && len(p.dynamic.document) != 0 && paused.Request.URL == p.dynamic.documentURL && paused.Request.Method == "GET":
		doc, p.dynamic.document = p.dynamic.document, nil
		policy = dynamicPolicy
	default:
		_, err := p.send(session, "Fetch.failRequest", obj{"requestId": paused.RequestID, "errorReason": "BlockedByClient"})
		return err
	}
	defer clear(doc)
	_, err := p.send(session, "Fetch.fulfillRequest", obj{"requestId": paused.RequestID, "responseCode": 200,
		"responseHeaders": []obj{
			{"name": "Content-Type", "value": "text/html; charset=utf-8"},
			{"name": "Content-Security-Policy", "value": policy},
			{"name": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=(), fullscreen=(), display-capture=(), payment=(), usb=(), serial=(), bluetooth=(), hid=(), publickey-credentials-get=(), local-fonts=(), screen-wake-lock=()"},
			{"name": "X-DNS-Prefetch-Control", "value": "off"}, {"name": "Referrer-Policy", "value": "no-referrer"}, {"name": "Cache-Control", "value": "no-store"}},
		"body": base64.StdEncoding.EncodeToString(doc)})
	return err
}

func (s *Surface) initialize() error {
	var targets struct {
		TargetInfos []struct{ TargetID, Type, URL string }
	}
	if err := s.call("Target.getTargets", nil, &targets); err != nil {
		return err
	}
	var page string
	for _, t := range targets.TargetInfos {
		if t.Type == "page" && t.URL == "about:blank" {
			if page != "" {
				return errBrowser
			}
			page = t.TargetID
		}
	}
	if page == "" {
		return errors.New("singlepage: no private blank tab")
	}
	if err := s.call("Browser.setDownloadBehavior", obj{"behavior": "deny"}, nil); err != nil {
		return err
	}
	var attached struct{ SessionID string }
	if err := s.call("Target.attachToTarget", obj{"targetId": page, "flatten": true}, &attached); err != nil {
		return err
	}
	if attached.SessionID == "" {
		return errBrowser
	}
	s.target = attached.SessionID
	if err := s.call("Page.enable", nil, nil); err != nil {
		return err
	}
	if err := s.call("Page.setInterceptFileChooserDialog", obj{"enabled": true, "cancel": true}, nil); err != nil {
		return err
	}
	if err := s.call("Page.addScriptToEvaluateOnNewDocument", obj{"source": restrict}, nil); err != nil {
		return err
	}
	if err := s.call("Emulation.setDeviceMetricsOverride", obj{"width": s.v.Width, "height": s.v.Height, "deviceScaleFactor": 1, "mobile": true}, nil); err != nil {
		return err
	}
	if err := s.call("Emulation.setTouchEmulationEnabled", obj{"enabled": true}, nil); err != nil {
		return err
	}
	if err := s.call("Fetch.enable", obj{"patterns": []obj{{"urlPattern": "*"}}}, nil); err != nil {
		return err
	}
	if err := s.call("Target.setAutoAttach", obj{"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}, nil); err != nil {
		return err
	}
	if s.dynamic != nil {
		if err := s.watch(s.target); err != nil {
			return err
		}
	}
	var nav struct{ ErrorText string }
	if err := s.call("Page.navigate", obj{"url": isolatedURL}, &nav); err != nil {
		return err
	}
	if nav.ErrorText != "" {
		return errors.New("singlepage: offline navigation failed")
	}
	return nil
}

func (s *Surface) Apply(ctx context.Context, in homebrowser.Input) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !in.Valid(s.v) {
		return homebrowser.ErrInvalidInput
	}
	defer s.bound(ctx)()
	if err := s.verifyFrame(); err != nil {
		return err
	}
	switch in.Kind {
	case "tap":
		if err := s.call("Input.dispatchTouchEvent", obj{"type": "touchStart", "touchPoints": []obj{{"x": in.X, "y": in.Y}}}, nil); err != nil {
			return err
		}
		return s.call("Input.dispatchTouchEvent", obj{"type": "touchEnd", "touchPoints": []obj{}}, nil)
	case "text":
		return s.call("Input.insertText", obj{"text": in.Text}, nil)
	case "scroll":
		return s.call("Input.dispatchMouseEvent", obj{"type": "mouseWheel", "x": in.X, "y": in.Y, "deltaX": 0, "deltaY": in.Delta}, nil)
	case "backspace":
		for _, kind := range []string{"rawKeyDown", "keyUp"} {
			if err := s.call("Input.dispatchKeyEvent", obj{"type": kind, "key": "Backspace", "code": "Backspace", "windowsVirtualKeyCode": 8}, nil); err != nil {
				return err
			}
		}
		return nil
	}
	return homebrowser.ErrInvalidInput
}

func (s *Surface) Snapshot(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	defer s.bound(ctx)()
	var ready struct{ Result struct{ Value bool } }
	// Nothing from the viewer is interpolated into the page or browser code.
	const paint = `new Promise(resolve => {
   const afterPaint = () => requestAnimationFrame(() => requestAnimationFrame(() =>
     resolve(location.href === 'https://window.invalid/' && window.frames.length===1)));
   if(document.readyState === 'complete') afterPaint();
   else window.addEventListener('load',afterPaint,{once:true});
 })`
	if err := s.call("Runtime.evaluate", obj{"expression": paint, "returnByValue": true, "awaitPromise": true}, &ready); err != nil {
		return nil, err
	}
	if !ready.Result.Value {
		return nil, errors.New("singlepage: unexpected document")
	}
	if err := s.verifyFrame(); err != nil {
		return nil, err
	}
	var image struct{ Data string }
	if err := s.call("Page.captureScreenshot", obj{"format": "png", "fromSurface": true, "captureBeyondViewport": false}, &image); err != nil {
		return nil, err
	}
	if err := s.verifyFrame(); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(image.Data)
}

// Abort on navigations, additional frames or a replacement document, even
// if the resulting URL strings appear unchanged.
func (s *Surface) verifyFrame() error {
	type node struct{ ID, URL, LoaderID string }
	type frameTree struct {
		Frame       node
		ChildFrames []frameTree
	}
	var tree struct{ FrameTree frameTree }
	if err := s.call("Page.getFrameTree", nil, &tree); err != nil {
		return err
	}
	top := tree.FrameTree
	if top.Frame.URL != isolatedURL {
		return errors.New("singlepage: unexpected wrapper")
	}
	if len(top.ChildFrames) == 0 && s.subtarget != "" {
		var child struct{ FrameTree frameTree }
		if err := s.childCall("Page.getFrameTree", nil, &child); err != nil {
			return err
		}
		top.ChildFrames = append(top.ChildFrames, child.FrameTree)
	}
	if len(top.ChildFrames) == 0 {
		return errors.New("singlepage: missing isolated document")
	}
	if len(top.ChildFrames) != 1 || len(top.ChildFrames[0].ChildFrames) != 0 {
		return errors.New("singlepage: unexpected subframe")
	}
	c := top.ChildFrames[0].Frame
	want := "about:srcdoc"
	if s.dynamic != nil {
		want = s.dynamic.documentURL
	}
	if c.URL != want {
		return errors.New("singlepage: unexpected source")
	}
	if c.ID == "" || c.LoaderID == "" {
		return errors.New("singlepage: missing identity")
	}
	if s.child == "" {
		s.child = c.ID
		s.loader = c.LoaderID
	}
	if c.ID != s.child || c.LoaderID != s.loader {
		return errors.New("singlepage: document replaced")
	}
	return nil
}

// CheckFixture is used only by the local test program with hard-coded
// assertions. It is deliberately not part of homebrowser.Surface.
func (s *Surface) CheckFixture(expression string) bool {
	if s.verifyFrame() != nil {
		return false
	}
	var world struct{ ExecutionContextID int }
	if err := s.childCall("Page.createIsolatedWorld", obj{"frameId": s.child, "worldName": "lazywolf-fixture"}, &world); err != nil || world.ExecutionContextID == 0 {
		return false
	}
	var state struct{ Result struct{ Value bool } }
	return s.childCall("Runtime.evaluate", obj{"expression": expression, "contextId": world.ExecutionContextID, "returnByValue": true}, &state) == nil && state.Result.Value
}

func (s *Surface) ProfileRemoved() bool { _, err := os.Stat(s.profile); return os.IsNotExist(err) }

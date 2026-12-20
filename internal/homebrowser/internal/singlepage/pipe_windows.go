//go:build windows

// Package singlepage renders supplied HTML in a disposable offline window.
package singlepage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errBrowser = errors.New("singlepage: private Chromium pipe unavailable")

// Two inherited handles keep the browser control channel off TCP. No debug
// socket, daily profile, desktop capture or unknown executable from PATH.
type pipe struct {
	cmd         *exec.Cmd
	job         windows.Handle
	finished    windows.Handle
	assigned    bool
	document    []byte
	read, write *os.File
	reader      *bufio.Reader
	profile     string
	original    os.FileInfo
	exited      chan struct{}
	stop        func() bool
	once        sync.Once
	closed      error
	block       net.Listener
	target      string
	subtarget   string
	next        int
	dynamic     *livePage
}

func executable() string {
	for _, name := range []string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
	} {
		if st, err := os.Stat(name); err == nil && st.Mode().IsRegular() {
			return name
		}
	}
	return ""
}

// Do not let a Windows service or elevated host render page scripts.
func ordinaryUser() bool {
	var sid uint32
	if windows.ProcessIdToSessionId(uint32(os.Getpid()), &sid) != nil || sid == 0 {
		return false
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer token.Close()
	var elevated, size uint32
	if windows.GetTokenInformation(token, windows.TokenElevation, (*byte)(unsafe.Pointer(&elevated)), 4, &size) != nil || size != 4 || elevated != 0 {
		return false
	}
	user, err := token.GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return false
	}
	for _, wellKnown := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinLocalServiceSid, windows.WinNetworkServiceSid} {
		if user.User.Sid.IsWellKnown(wellKnown) {
			return false
		}
	}
	return true
}

// Installed only reports browser presence. A service still cannot launch it.
func Installed() bool { return executable() != "" }

func Available() bool { return ordinaryUser() && Installed() }

// The job owns descendants even if the host exits abruptly. Browser content
// is only loaded after assignment succeeds.
func (p *pipe) ownProcessTree() error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return errBrowser
	}
	p.job = job
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_JOB_MEMORY | windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
	info.BasicLimitInformation.ActiveProcessLimit = 16
	info.JobMemoryLimit = 1 << 30
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return errBrowser
	}
	// The browser's parent can exit before the last renderer has released
	// the profile. Subscribe before adding any process to avoid missing the
	// final JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO event.
	port, err := windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 1)
	if err != nil {
		return errBrowser
	}
	p.finished = port
	completion := struct {
		Key  uintptr
		Port windows.Handle
	}{1, port}
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectAssociateCompletionPortInformation, uintptr(unsafe.Pointer(&completion)), uint32(unsafe.Sizeof(completion))); err != nil {
		return errBrowser
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(p.cmd.Process.Pid))
	if err != nil {
		return errBrowser
	}
	defer windows.CloseHandle(process)
	if windows.AssignProcessToJobObject(job, process) != nil {
		return errBrowser
	}
	p.assigned = true
	return nil
}

func launch(ctx context.Context) (*pipe, error) {
	exe := executable()
	if exe == "" || !ordinaryUser() || ctx.Err() != nil {
		return nil, errBrowser
	}
	folder, err := os.MkdirTemp("", "lazywolf-window-")
	if err != nil {
		return nil, err
	}
	p := &pipe{profile: folder, exited: make(chan struct{})}
	p.original, err = os.Lstat(folder)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			p.close()
		}
	}()
	// A closed proxy handles even localhost and preconnect traffic. No
	// request is forwarded. Fetch is installed separately before navigation.
	p.block, err = net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, e := p.block.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	input, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer input.Close()
	p.write = w
	r, output, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer output.Close()
	p.read = r
	p.reader = bufio.NewReaderSize(r, 32<<10)
	handles := []syscall.Handle{syscall.Handle(input.Fd()), syscall.Handle(output.Fd())}
	for _, h := range handles {
		if err := windows.SetHandleInformation(windows.Handle(h), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			return nil, err
		}
	}
	cmd := exec.Command(exe, "--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-background-networking",
		"--disable-component-update", "--disable-extensions", "--disable-default-apps", "--disable-quic", "--disable-breakpad", "--mute-audio", "--disable-print-preview", "--disable-features=MediaRouter,Translate,OptimizationHints,AutofillServerCommunication", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--incognito", "--user-data-dir="+folder, "--proxy-server=http://"+p.block.Addr().String(), "--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
		"--remote-debugging-pipe", fmt.Sprintf("--remote-debugging-io-pipes=%d,%d", handles[0], handles[1]), "about:blank")
	// Never propagate deployment or signing variables to Chromium.
	cmd.Env = []string{}
	for _, key := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"} {
		if val := os.Getenv(key); val != "" {
			cmd.Env = append(cmd.Env, key+"="+val)
		}
	}
	cmd.Dir = folder
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: handles}
	if err = cmd.Start(); err != nil {
		return nil, errBrowser
	}
	p.cmd = cmd
	// Retain the original process handle until assignment to prevent PID reuse.
	err = p.ownProcessTree()
	go func() { _ = cmd.Wait(); close(p.exited) }()
	if err != nil {
		return nil, err
	}
	p.stop = context.AfterFunc(ctx, func() { _ = p.close() })
	ok = true
	return p, nil
}

func (p *pipe) closeJob() {
	if p.finished != 0 {
		defer windows.CloseHandle(p.finished)
	}
	if p.job == 0 {
		return
	}
	defer windows.CloseHandle(p.job)
	if !p.assigned {
		return
	}
	// No new work is admitted after the owning browser exits. Kill any
	// helpers that did not exit with it, then drain job notifications.
	_ = windows.TerminateJobObject(p.job, 1)
	const activeProcessZero = 4
	deadline := time.Now().Add(2 * time.Second)
	for {
		remaining := time.Until(deadline).Milliseconds()
		if remaining < 1 {
			return
		}
		var event uint32
		var key, pid uintptr
		// Job notifications put a PID, not a Go pointer, in lpOverlapped.
		if windows.GetQueuedCompletionStatus(p.finished, &event, &key, (**windows.Overlapped)(unsafe.Pointer(&pid)), uint32(remaining)) != nil || event == activeProcessZero {
			return
		}
	}
}

func (p *pipe) close() error {
	p.once.Do(func() {
		if p.cmd != nil {
			// EOF closes a pipe-controlled browser. Bound cleanup even if startup
			// was interrupted or the browser never began processing commands.
			// A full pipe can otherwise deadlock Close while the renderer is stuck.
			go p.write.Close()
			select {
			case <-p.exited:
			case <-time.After(2 * time.Second):
				if p.job != 0 {
					_ = windows.TerminateJobObject(p.job, 1)
				}
				p.cmd.Process.Kill()
				<-p.exited
			}
		}
		p.closeJob()
		if p.read != nil {
			p.read.Close()
		}
		if p.write != nil {
			p.write.Close()
		}
		if p.block != nil {
			p.block.Close()
		}
		st, err := os.Lstat(p.profile)
		if err != nil || !st.IsDir() || !os.SameFile(st, p.original) || !strings.HasPrefix(filepath.Base(p.profile), "lazywolf-window-") || !strings.EqualFold(filepath.Dir(p.profile), filepath.Clean(os.TempDir())) {
			p.closed = errors.New("singlepage: profile identity changed")
			return
		}
		p.closed = os.RemoveAll(p.profile)
	})
	return p.closed
}

type obj = map[string]any
type response struct {
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Session string          `json:"sessionId"`
}

func (p *pipe) send(target, method string, params obj) (int, error) {
	p.next++
	cmd := obj{"id": p.next, "method": method}
	if target != "" {
		cmd["sessionId"] = target
	}
	if params != nil {
		cmd["params"] = params
	}
	data, err := json.Marshal(cmd)
	if err != nil {
		return 0, err
	}
	_, err = p.write.Write(append(data, 0))
	return p.next, err
}

func (p *pipe) receive() (response, error) {
	var m response
	var b []byte
	for {
		part, err := p.reader.ReadSlice(0)
		if len(b)+len(part) > 16<<20 {
			return m, errBrowser
		}
		b = append(b, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return m, fmt.Errorf("singlepage: pipe read: %w", err)
		}
		break
	}
	if json.Unmarshal(bytes.TrimSuffix(b, []byte{0}), &m) != nil {
		return m, errBrowser
	}
	if len(m.Error) != 0 {
		return m, fmt.Errorf("singlepage: command %d declined", m.ID)
	}
	return m, nil
}

// Renderer instructions and page events stay on the host. Only the fixed
// operations implemented by the host can reach this interface.
func (p *pipe) call(method string, params obj, out any) error {
	return p.request(p.target, method, params, out)
}

func (p *pipe) childCall(method string, params obj, out any) error {
	if p.subtarget != "" {
		return p.request(p.subtarget, method, params, out)
	}
	return p.call(method, params, out)
}

func (p *pipe) request(target, method string, params obj, out any) error {
	id, err := p.send(target, method, params)
	if err != nil {
		return err
	}
	for {
		m, err := p.message()
		if err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		if err := p.event(m); err != nil {
			return err
		}
		if m.ID == id {
			if m.Session != target {
				return errBrowser
			}
			if out != nil {
				return json.Unmarshal(m.Result, out)
			}
			return nil
		}
	}
}

// A live page must enforce exactly the same checks when it is idle as it
// does while answering a particular viewer command.
func (p *pipe) event(m response) error {
	switch m.Method {
	case "Page.fileChooserOpened", "Page.javascriptDialogOpening", "Page.windowOpen", "Inspector.targetCrashed":
		return errBrowser
	case "Target.attachedToTarget":
		if p.target != "" {
			return p.attachSubframe(m)
		}
	case "Target.detachedFromTarget":
		return errors.New("singlepage: document detached")
	case "Fetch.requestPaused":
		if m.Session != p.target && (p.subtarget == "" || m.Session != p.subtarget) {
			return errBrowser
		}
		return p.fulfill(m.Session, m.Params)
	case "Runtime.bindingCalled":
		if p.dynamic != nil {
			return p.dynamic.changed(m)
		}
	}
	return nil
}

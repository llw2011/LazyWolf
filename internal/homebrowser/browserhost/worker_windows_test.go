//go:build windows

package browserhost

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"lazywolf/internal/homebrowser/internal/singlepage"
)

func TestWorkerRequiresOneLoggedInSession(t *testing.T) {
	type session = windows.WTS_SESSION_INFO
	zero := session{SessionID: 0, State: windows.WTSActive}
	active := session{SessionID: 12, State: windows.WTSActive}
	console := session{SessionID: 2, State: windows.WTSConnected}
	rdp := session{SessionID: 3, State: windows.WTSDisconnected}
	for _, tc := range []struct {
		name     string
		sessions []session
		users    map[uint32]bool
		want     uint32
	}{
		{"no desktop", []session{zero}, nil, 0},
		{"empty disconnected", []session{rdp}, map[uint32]bool{3: false}, 0},
		{"signed in", []session{zero, active}, map[uint32]bool{12: true}, 12},
		{"disconnected RDP, empty console", []session{zero, rdp, console}, map[uint32]bool{3: true, 2: false}, 3},
		{"multiple users", []session{active, rdp}, map[uint32]bool{12: true, 3: true}, 0},
		{"unknown session", []session{rdp, console}, map[uint32]bool{3: true}, 0},
		{"not fully connected", []session{console}, map[uint32]bool{2: true}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := uniqueSession(tc.sessions, func(id uint32) (bool, bool) { present, known := tc.users[id]; return present, known })
			wantReason := map[string]string{
				"no desktop": "login_required", "empty disconnected": "login_required",
				"multiple users": "multiple_users", "unknown session": "session_unknown", "not fully connected": "session_unknown",
			}[tc.name]
			if reason != wantReason {
				t.Errorf("got reason %q, want %q", reason, wantReason)
			}
			if got != tc.want {
				t.Fatalf("got session %d, want %d", got, tc.want)
			}
		})
	}
}

func TestWorkerDispatchIsNotACommandRunner(t *testing.T) {
	if _, handled := TryWorker([]string{"run"}); handled {
		t.Fatal("ordinary invocation intercepted")
	}
	suffix := strings.Repeat("f", 32)
	if pid, ok := parseWorkerName("42-" + suffix); !ok || pid != 42 {
		t.Fatal("valid launch ID rejected")
	}
	for _, name := range []string{"", "0-" + suffix, "042-" + suffix, "-1-" + suffix,
		"4294967296-" + suffix, "1-" + suffix + "x", "1-" + suffix[:31], "1-" + suffix[:31] + "/",
		"\\\\host\\pipe\\name", "http://127.0.0.1:1234/"} {
		if _, ok := parseWorkerName(name); ok {
			t.Error("invalid pipe name accepted")
		}
	}
	for _, args := range [][]string{{workerSwitch}, {workerSwitch, "bad"}, {workerSwitch, "42-" + suffix, "extra"}} {
		if code, handled := TryWorker(args); !handled || code == 0 {
			t.Error("invalid worker invocation accepted")
		}
	}
}

func TestWorkerUserCheck(t *testing.T) {
	if installedService() != "" {
		t.Fatal("test process must never run as service broker")
	}
	if workerIdentity(0, 1) != "" {
		t.Fatal("missing token accepted")
	}
	if !singlepage.Available() {
		t.Skip("no ordinary renderer session")
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	var session uint32
	if windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session) != nil ||
		workerIdentity(token, session) == "" || workerIdentity(token, session+1) != "" || workerIdentity(token, 0) != "" {
		t.Fatal("worker eligibility does not match current user and session")
	}
}

func TestWorkerCancelsOnDesktopChange(t *testing.T) {
	if currentSession.Load() != nil {
		t.Fatal("unexpected service initialization")
	}
	EnableServiceWorker()
	defer func() { currentSession.Swap(nil).cancel() }()
	first := currentSession.Load()
	SessionChanged()
	if first.ctx.Err() != context.Canceled || currentSession.Load().ctx.Err() != nil {
		t.Fatal("desktop change failed to retire only the previous session")
	}
}

// Use this test process on both ends. No service, other session, visible
// window, network listener, elevated token or access to the desktop is needed.
func TestWorkerPipeIdentityAndCancellation(t *testing.T) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	name := windows.StringToUTF16Ptr(workerPipePrefix + "test-" + hex.EncodeToString(random[:]))
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	server, err := windows.CreateNamedPipe(name,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, &sa)
	if err != nil {
		t.Fatal(err)
	}
	client, err := windows.CreateFile(name, workerPipeRights, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		windows.CloseHandle(server)
		t.Fatal(err)
	}
	defer func() {
		if client != 0 {
			windows.CloseHandle(client)
		}
	}()
	pid := windows.GetCurrentProcessId()
	proc := windows.ProcessInformation{Process: windows.CurrentProcess(), ProcessId: pid}
	ok := connectWorker(t.Context(), server, proc)
	f := os.NewFile(uintptr(server), "test-worker")
	defer f.Close()
	if !ok {
		t.Fatal("worker PID not recognized")
	}
	var parent uint32
	if windows.GetNamedPipeServerProcessId(client, &parent) != nil || parent != pid {
		t.Fatal("service PID not recognized")
	}
	var session uint32
	if windows.ProcessIdToSessionId(pid, &session) != nil || !pipeServerSession(client, session) ||
		pipeServerSession(client, session+1) {
		t.Fatal("service session not recognized")
	}
	if _, err := windows.GetSecurityInfo(client, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_, _ = readWorkerPacket(f, true)
		close(done)
	}()
	go f.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		windows.CloseHandle(client)
		client = 0
		t.Fatal("pipe closure did not cancel outstanding read")
	}
}

//go:build windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"lazywolf/internal/client"
	"lazywolf/internal/console"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/lock"
	"lazywolf/internal/tlspin"
)

func TestAcceptanceServerStartupAndCleanupAreSerialized(t *testing.T) {
	for range 12 {
		root := testRoot(t)
		start := make(chan struct{})
		type result struct {
			guard *lock.Lock
			err   error
		}
		started := make(chan result, 1)
		cleaned := make(chan error, 1)
		go func() { <-start; guard, err := acquireFixtureGuard(root); started <- result{guard, err} }()
		go func() { <-start; cleaned <- cleanup(root) }()
		close(start)
		server, cleanupErr := <-started, <-cleaned
		if server.err == nil {
			if cleanupErr == nil {
				_ = server.guard.Release()
				t.Fatal("cleanup deleted a starting server")
			}
			if _, err := os.Stat(filepath.Join(root, markerName)); err != nil {
				_ = server.guard.Release()
				t.Fatal("starting server root was removed")
			}
			_ = server.guard.Release()
			if err := cleanup(root); err != nil {
				t.Fatal(err)
			}
		} else {
			if cleanupErr != nil {
				t.Fatalf("neither startup nor cleanup completed: %v", cleanupErr)
			}
			if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("cleanup winner left a root")
			}
		}
		if guard, err := acquireFixtureGuard(root); err == nil {
			_ = guard.Release()
			t.Fatal("late startup revived a deleted root")
		}
	}
}

func TestAcceptanceServerCannotEnterCleanupDeletionWindow(t *testing.T) {
	root := testRoot(t)
	lifecycle, err := acquireLifecycle(root)
	if err != nil {
		t.Fatal(err)
	}
	var m marker
	if err := readJSON(filepath.Join(root, markerName), &m); err != nil {
		t.Fatal(err)
	}
	m.Closed = true
	if err := writePrivateJSON(filepath.Join(root, markerName), m); err != nil {
		t.Fatal(err)
	}
	// Cleanup has released its inner fixture.lock before RemoveAll, while
	// still holding the stable lifecycle lock. Startup must not pass it.
	if guard, err := acquireFixtureGuard(root); err == nil {
		_ = guard.Release()
		t.Fatal("startup entered deletion window")
	}
	_ = lifecycle.Release()
	if guard, err := acquireFixtureGuard(root); err == nil {
		_ = guard.Release()
		t.Fatal("startup ignored closed marker")
	}
	if err := cleanup(root); err != nil {
		t.Fatal(err)
	}
}

func TestAcceptanceGUIBlocksCleanupThroughStartupAndWait(t *testing.T) {
	root := testRoot(t)
	checking, startAllowed, running, exitAllowed := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- withGUIGuard(root, func() error { close(checking); <-startAllowed; return nil }, func(*lifecycleGuard) error { close(running); <-exitAllowed; return nil })
	}()
	<-checking
	if cleanup(root) == nil {
		t.Fatal("cleanup ran during GUI startup")
	}
	close(startAllowed)
	<-running
	if cleanup(root) == nil {
		t.Fatal("cleanup ran while idle/claiming GUI remained alive")
	}
	close(exitAllowed)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := cleanup(root); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := withGUIGuard(root, func() error { called = true; return nil }, func(*lifecycleGuard) error { called = true; return nil }); err == nil || called {
		t.Fatal("late GUI launch recreated a deleted session")
	}
}

func TestAcceptanceClosedMarkerAndExecutableLayout(t *testing.T) {
	root := testRoot(t)
	var m marker
	if err := readJSON(filepath.Join(root, markerName), &m); err != nil {
		t.Fatal(err)
	}
	m.Closed = true
	if err := writePrivateJSON(filepath.Join(root, markerName), m); err != nil {
		t.Fatal(err)
	}
	if err := withGUIGuard(root, func() error { t.Error("closed fixture checked network"); return nil }, func(*lifecycleGuard) error { t.Error("closed fixture launched GUI"); return nil }); err == nil {
		t.Fatal("closed marker ignored")
	}
	badExe := filepath.Join(filepath.Dir(root), "desktop.exe")
	if err := os.WriteFile(badExe, []byte("test-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := desktopDataPath(root, badExe); err == nil {
		t.Fatal("data inside executable directory accepted")
	}
	bin := filepath.Join(filepath.Dir(root), "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	goodExe := filepath.Join(bin, "desktop.exe")
	if err := os.WriteFile(goodExe, []byte("test-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := desktopDataPath(root, goodExe); err != nil || data != filepath.Join(root, "client-data") {
		t.Fatal("sibling binary/data layout rejected")
	}
	if err := cleanup(root); err != nil {
		t.Fatal(err)
	}
}

func TestAcceptanceGuardChild(t *testing.T) {
	if os.Getenv("LAZYWOLF_ACCEPTANCE_GUARD_CHILD") != "1" {
		return
	}
	fmt.Fprintln(os.Stdout, "ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestAcceptanceGUIInheritedGuardSurvivesWrapperRelease(t *testing.T) {
	root := testRoot(t)
	guard, err := acquireLifecycle(root)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Release()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestAcceptanceGuardChild$")
	cmd.Env = append(os.Environ(), "LAZYWOLF_ACCEPTANCE_GUARD_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(guard.handle)}}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	ready := make(chan bool, 1)
	go func() {
		line, err := bufio.NewReader(output).ReadString('\n')
		ready <- err == nil && strings.TrimSpace(line) == "ready"
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("hidden child did not start")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hidden child readiness timed out")
	}
	if err := guard.Release(); err != nil {
		t.Fatal(err)
	}
	if cleanup(root) == nil {
		t.Fatal("cleanup ignored inherited GUI handle after wrapper release")
	}
	_ = input.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(root); err != nil {
		t.Fatal(err)
	}
}

func localTargets(t *testing.T) targets {
	t.Helper()
	destination, err := parseTargets("127.0.0.1:17880", "127.0.0.1:17822", "127.0.0.1:17889")
	if err != nil {
		t.Fatal(err)
	}
	return destination
}

func testRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "desktop-acceptance-test")
	if err := prepareRoot(root); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestAcceptanceTargetsAndRootAreExplicit(t *testing.T) {
	for _, bad := range []string{"", "localhost:80", "0.0.0.0:80", "[::1]:80", "127.0.0.1:0", "8.8.8.8:80", "224.0.0.1:80"} {
		if _, err := parseTargets(bad, "127.0.0.1:22", "127.0.0.1:3389"); err == nil {
			t.Fatalf("target accepted: %s", bad)
		}
	}
	for _, bad := range []string{"", ".", `C:\`, `C:\production`, `C:\config\secure`} {
		if validateRoot(bad) == nil {
			t.Fatal("unsafe root accepted")
		}
	}
	root := testRoot(t)
	if prepareRoot(root) == nil {
		t.Fatal("existing root reused")
	}
	var output bytes.Buffer
	if code := execute([]string{"serve", "-root", root}, &output); code == 0 || strings.Contains(output.String(), root) {
		t.Fatal("missing targets accepted or raw arguments echoed")
	}
	if err := cleanup(root); err != nil {
		t.Fatal(err)
	}
}

func TestAcceptanceActualClaimCatalogAndRevocation(t *testing.T) {
	root := testRoot(t)
	st, device, err := openFixtureStore(root, localTargets(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if len(st.Devices()) != 1 || len(st.Services()) != 3 || len(st.Grants()) != 3 {
		t.Fatal("fixture scope widened")
	}
	cfg := fixtureConfig(st)
	defer cfg.PrivateKey.Zero()
	if cfg.ListenAddr != netip.MustParseAddr("127.0.0.1") || cfg.ListenPort != wgPort || cfg.DNSUpstream != netip.MustParseAddrPort("127.0.0.1:9") {
		t.Fatal("fixture network boundary changed")
	}
	for i, service := range st.Services() {
		if service.TargetHost != "127.0.0.1" || service.HTTPCompat != (i == 0) {
			t.Fatal("fixture targeted a non-loopback service")
		}
	}
	// The test serves only HTTPS over loopback; no engine or service target is
	// started. It exercises the same real claim/catalog handlers as the fixture.
	httpServer := httptest.NewUnstartedServer(nil)
	if httpServer.Listener.Addr().(*net.TCPAddr).IP.String() != "127.0.0.1" {
		t.Fatal("non-loopback test listener")
	}
	csrv, err := console.New(console.Config{Store: st, Hosts: []string{httpServer.Listener.Addr().String()}, TLS: true, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	defer csrv.Close()
	httpServer.Config.Handler = csrv.Handler()
	httpServer.StartTLS()
	defer httpServer.Close()
	pin := tlspin.Of(httpServer.Certificate())
	code, err := issueClaim(st, device.ID, httpServer.URL, pin)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(filepath.Join(root, claimName), []byte(code)); err != nil {
		t.Fatal(err)
	}
	assertOwnerOnly(t, filepath.Join(root, claimName))
	if err := writePrivateJSON(filepath.Join(root, controlName), control{Pin: strings.Repeat("ab", 32)}); err != nil {
		t.Fatal(err)
	}
	if claimPreparedClient(root, httpServer.URL) == nil {
		t.Fatal("claim pin not tied to fixture control")
	}
	if err := writePrivateJSON(filepath.Join(root, controlName), control{Pin: pin.String()}); err != nil {
		t.Fatal(err)
	}
	if claimPreparedClient(root, "https://127.0.0.1:1") == nil {
		t.Fatal("foreign fixture origin accepted")
	}
	claim := func() error {
		return withGUIGuard(root, func() error { return nil }, func(*lifecycleGuard) error { return claimPreparedClient(root, httpServer.URL) })
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	data := filepath.Join(root, "client-data")
	if err := claim(); err != nil {
		t.Fatal(err)
	}
	p, err := client.Load(data, "home")
	if err != nil {
		t.Fatal(err)
	}
	if p.ConsoleOrigin != httpServer.URL || len(p.Endpoints) != 1 || p.Endpoints[0] != "127.0.0.1:17862" {
		t.Fatal("claim did not retain isolated endpoint")
	}
	dir, _ := client.Dir(data, "home")
	if running, err := client.Running(dir); err != nil || running {
		t.Fatal("preclaim started a tunnel")
	}
	if _, err := os.Stat(filepath.Join(dir, client.StatusFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preclaim created live status")
	}
	secrets, err := client.LoadSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer secrets.Zero()
	reply, err := client.FetchServices(ctx, p, &secrets)
	if err != nil || len(reply.Services) != 3 {
		t.Fatal("actual catalog exchange failed")
	}
	if err := claim(); err == nil {
		t.Fatal("single-use claim reused")
	}
	if profiles, err := client.List(data); err != nil || len(profiles) != 1 {
		t.Fatal("repeat claim left another profile")
	}
	if err := st.RevokeDevice(device.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.FetchServices(ctx, p, &secrets); !errors.Is(err, devicecatalog.ErrAuth) {
		t.Fatal("revocation not enforced")
	}
	httpServer.Close()
	csrv.Close()
	st.Close()
	if err := cleanup(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixture root remained")
	}
}

func TestAcceptanceCleanupRespectsRunningAndMarker(t *testing.T) {
	root := testRoot(t)
	guard, err := lock.Acquire(filepath.Join(root, guardName))
	if err != nil {
		t.Fatal(err)
	}
	if cleanup(root) == nil {
		t.Fatal("live fixture cleaned")
	}
	_ = guard.Release()
	clientDir, _ := client.Dir(filepath.Join(root, "client-data"), "home")
	if err := os.MkdirAll(clientDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clientDir, client.ProfileFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	profileGuard, err := lock.Acquire(filepath.Join(clientDir, client.LockFile))
	if err != nil {
		t.Fatal(err)
	}
	if cleanup(root) == nil {
		t.Fatal("running client cleaned")
	}
	_ = profileGuard.Release()
	if err := writePrivateJSON(filepath.Join(root, markerName), marker{Format: "lazywolf-desktop-acceptance/1", Root: filepath.Dir(root), RunID: strings.Repeat("x", 43)}); err != nil {
		t.Fatal(err)
	}
	if cleanup(root) == nil {
		t.Fatal("mismatched marker allowed deletion")
	}
}

func assertOwnerOnly(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sddl := sd.String()
	if !strings.Contains(sddl, user.User.Sid.String()) || strings.Count(sddl, "(A;") != 1 || !strings.Contains(sddl, "D:P") {
		t.Fatal("claim file is not current-user-only")
	}
}

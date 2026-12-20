//go:build windows

package rolemaintenance

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/relay"
)

// Only serve sockets owned by the test process. No installed services, system
// certificate stores or fixed ports are involved.
func localRoleTLS(t *testing.T, maxTLS uint16, protocols []string, serve func(*tls.Conn)) uint16 {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   protocols,
		MaxVersion:   maxTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { _ = l.Close(); <-done })
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			c := conn.(*tls.Conn)
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if c.Handshake() == nil {
				serve(c)
			}
			_ = c.Close()
		}
	}()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

func localRoleHealth(t *testing.T, status int, body string, requests *atomic.Int32) uint16 {
	t.Helper()
	return localRoleTLS(t, tls.VersionTLS13, []string{"http/1.1"}, func(c *tls.Conn) {
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			t.Errorf("health request: %v", err)
			return
		}
		defer r.Body.Close()
		requests.Add(1)
		if r.Method != http.MethodGet || r.RequestURI != "/healthz" || r.Host != c.LocalAddr().String() ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("expected only an unauthenticated loopback GET /healthz")
		}
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nLocation: /other\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			status, http.StatusText(status), len(body), body)
	})
}

func TestLocalRolesHealth(t *testing.T) {
	pid := uint32(os.Getpid())
	for _, tc := range []struct {
		name       string
		code       int
		body, want string
	}{
		{"healthy", 200, "ok 0.1.69\n", "0.1.69"},
		{"redirect", 302, "ok 0.1.69", ""},
		{"unavailable", 503, "ok 0.1.69", ""},
		{"ordinary site", 200, "<html>0.1.69</html>", ""},
		{"bad version", 200, "ok 0.1.69 trailing", ""},
		{"too long", 200, "ok 0.1.69" + strings.Repeat(" ", 64), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			port := localRoleHealth(t, tc.code, tc.body, &requests)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if v, ok := probeLocal(ctx, pid, port, true); v != "" || ok {
				t.Fatal("canceled probe accepted")
			}
			if v, ok := probeLocal(t.Context(), pid+1, port, true); v != "" || ok {
				t.Fatal("wrong owner accepted")
			}
			if v, ok := probeLocal(t.Context(), pid, port, true); v != tc.want || ok {
				t.Fatalf("got (%q, %v), want (%q, false)", v, ok, tc.want)
			}
			if n := requests.Load(); n != 1 {
				t.Fatalf("sent %d requests, want only the original health check", n)
			}
		})
	}
}

func TestLocalRolesALPN(t *testing.T) {
	pid := uint32(os.Getpid())
	for _, tc := range []struct {
		name      string
		maxTLS    uint16
		protocols []string
		want      bool
	}{
		{"relay", tls.VersionTLS13, []string{relay.ALPN}, true},
		{"older TLS", tls.VersionTLS12, []string{relay.ALPN}, false},
		{"no ALPN", tls.VersionTLS13, nil, false},
		{"ordinary HTTPS", tls.VersionTLS13, []string{"http/1.1"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := localRoleTLS(t, tc.maxTLS, tc.protocols, func(c *tls.Conn) {
				if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
					t.Errorf("expected clean close without application data, got %d, %v", n, err)
				}
			})
			if v, ok := probeLocal(t.Context(), pid+1, port, false); v != "" || ok {
				t.Fatal("wrong owner accepted")
			}
			if v, ok := probeLocal(t.Context(), pid, port, false); v != "" || ok != tc.want {
				t.Fatalf("got (%q, %v), want empty version and relay=%v", v, ok, tc.want)
			}
		})
	}
}

func TestLocalRolesHostPorts(t *testing.T) {
	pid := uint32(os.Getpid())
	var requests atomic.Int32
	console := localRoleHealth(t, 200, "ok 1.2.3", &requests)
	if v, r := inspectHostPorts(t.Context(), pid, console, true); v != "" || r.State != Stopped || requests.Load() != 0 {
		t.Fatalf("plain console should be excluded, got %q, %+v", v, r)
	}
	if v, r := inspectHostPorts(t.Context(), pid, console, false); v != "1.2.3" || r.State != Stopped {
		t.Fatalf("console only: got %q, %+v", v, r)
	}
	localRoleHealth(t, 200, "ok 2.3.4", &requests)
	if v, r := inspectHostPorts(t.Context(), pid, console, false); v != "1.2.3" || r.State == Running {
		t.Fatalf("extra HTTPS listener must not count as relay: %q, %+v", v, r)
	}
	port := localRoleTLS(t, tls.VersionTLS13, []string{relay.ALPN}, func(c *tls.Conn) {
		_, _ = c.Read(make([]byte, 1))
	})
	if v, r := inspectHostPorts(t.Context(), pid, console, false); v != "1.2.3" || r.State != Running || r.Port != port {
		t.Fatalf("expected console and relay on %d, got %q, %+v", port, v, r)
	}
}

func TestLocalRolesConsoleOptions(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		port  uint16
		plain bool
	}{
		{nil, 7660, true},
		{[]string{"-allow-lan", "-console", ":18665"}, 18665, false},
		{[]string{"--console=127.0.0.1:8555", "--allow-lan=1", "--insecure-http"}, 8555, true},
		{[]string{"--allow-lan=true", "-insecure-http=false"}, 7660, false},
		{[]string{"-console"}, 0, false},
		{[]string{"-console=bad"}, 0, false},
		{[]string{"-console=:65536"}, 0, false},
		{[]string{"-console=:0"}, 0, false},
	} {
		if p, plain := consoleOptions(tc.args); p != tc.port || plain != tc.plain {
			t.Errorf("%q: got (%d,%v), want (%d,%v)", tc.args, p, plain, tc.port, tc.plain)
		}
	}
}

func TestLocalRolesServiceState(t *testing.T) {
	for _, tc := range []struct {
		state svc.State
		pid   uint32
		want  RuntimeState
	}{
		{svc.Running, 12, Running},
		{svc.Stopped, 0, Stopped},
		{svc.StartPending, 0, Changing},
		{svc.StopPending, 12, Changing},
		{svc.Running, 0, Unknown},
		{svc.Stopped, 12, Unknown},
		{svc.Paused, 12, Unknown},
	} {
		if got := serviceState(svc.Status{State: tc.state, ProcessId: tc.pid}); got != tc.want {
			t.Errorf("state %d pid %d: got %d, want %d", tc.state, tc.pid, got, tc.want)
		}
	}
}

func TestLocalRolesReleaseImages(t *testing.T) {
	host, gateway := os.Getenv("LAZYWOLF_TEST_HOST_IMAGE"), os.Getenv("LAZYWOLF_TEST_RELAY_IMAGE")
	if host == "" && gateway == "" {
		t.Skip("no release images specified")
	}
	if !isRoleImage(host, Host) || isRoleImage(host, Relay) || !isRoleImage(gateway, Relay) || isRoleImage(gateway, Host) {
		t.Fatal("released command identities do not match roles")
	}
}

func TestLocalRolesManualCandidates(t *testing.T) {
	if args := processArguments(windows.CurrentProcess()); len(args) == 0 || args[0] != os.Args[0] {
		t.Fatal("unable to identify local process arguments")
	}
	if port, _ := manualConsole([]string{"lazywolf.exe", "client", "run", "-console=:7660"}); port != 0 {
		t.Fatal("a client forward is not a host")
	}
	if port, plain := manualConsole([]string{"lazywolf.exe", "run", "--console=:8123"}); port != 8123 || !plain {
		t.Fatal("manual host not recognized")
	}
	for _, tc := range []struct {
		name string
		role Role
	}{
		{"lazywolf.exe", Host},
		{"LazyWolf-0.1.69-Windows-amd64.exe", Host},
		{"lazywolf-relay.exe", Relay},
		{"lazywolf-relay-0.1.69-windows-amd64.exe", Relay},
		{"lazywolf-client.exe", ""},
		{"lazywolf-desktop-0.1.42-windows-amd64.exe", ""},
		{"old-lazywolf.exe", ""},
	} {
		var got Role
		if m := manualName.FindStringSubmatch(tc.name); m != nil {
			got = Host
			if m[1] != "" {
				got = Relay
			}
		}
		if got != tc.role {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.role)
		}
	}
	// Even a real Go executable must not count if its command doesn't match.
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if isRoleImage(path, Host) || isRoleImage(path, Relay) {
		t.Fatal("test executable recognized as a host or relay")
	}
}

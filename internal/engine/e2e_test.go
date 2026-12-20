package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"lazywolf/internal/store"
	"lazywolf/internal/wgnet"
)

// Everything in this file listens on 127.0.0.1 only.

var loopback = netip.MustParseAddr("127.0.0.1")

// tcpEcho is a 127.0.0.1 TCP echo server that tracks its connections.
type tcpEcho struct {
	ln     net.Listener
	mu     sync.Mutex
	closed chan string // receives "closed" when a server-side conn ends
}

func startTCPEcho(t *testing.T) *tcpEcho {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &tcpEcho{ln: ln, closed: make(chan string, 16)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				c.Close()
				e.closed <- "closed"
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return e
}

func (e *tcpEcho) port() uint16 { return uint16(e.ln.Addr().(*net.TCPAddr).Port) }

func startUDPEcho(t *testing.T, prefix string) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(append([]byte(prefix), buf[:n]...), a)
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

type rig struct {
	t      *testing.T
	src    *fakeSource
	eng    *Engine
	logs   *logSink
	client *device.Device
	tnet   *netstack.Net
	echo   *tcpEcho
	secret [][]byte // key material that must never be logged
}

const (
	svcEcho   = "echo"
	svcClosed = "closed" // exists, not granted
	svcUDP    = "uecho"
)

// newRig starts an engine and a client; opts adjust the engine config.
func newRig(t *testing.T, opts ...func(*Config)) *rig {
	t.Helper()
	r := &rig{t: t, src: newFakeSource(), logs: &logSink{t: t}}
	r.echo = startTCPEcho(t)
	udpPort := startUDPEcho(t, "u:")
	dnsPort := startUDPEcho(t, "dns:")

	serverPriv, serverPub := mustKeyPair(t)
	clientPriv, clientPub := mustKeyPair(t)
	psk := mustPSK(t)
	r.secret = [][]byte{bytes.Clone(serverPriv[:]), bytes.Clone(clientPriv[:]), bytes.Clone(psk[:])}

	r.src.addDevice("dev1", "laptop", "10.66.66.2", clientPub, psk, store.StatusActive)
	r.src.addService(store.Service{ID: svcEcho, Name: "Echo", VirtualIP: vip1, Port: 8080, Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: r.echo.port()})
	r.src.addService(store.Service{ID: svcClosed, Name: "Closed", VirtualIP: vip1, Port: 9090, Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: r.echo.port()})
	r.src.addService(store.Service{ID: svcUDP, Name: "UEcho", VirtualIP: vip2, Port: 5353, Proto: store.UDP, TargetHost: "localhost", TargetPort: udpPort})
	r.src.grant("dev1", svcEcho)
	r.src.grant("dev1", svcUDP)

	cfg := DefaultConfig(store.DefaultSettings())
	cfg.ListenAddr = loopback
	cfg.ListenPort = 0
	cfg.PrivateKey = serverPriv
	cfg.DNSUpstream = netip.AddrPortFrom(loopback, dnsPort)
	cfg.Logf = r.logs.logf
	cfg.Verbose = true
	for _, o := range opts {
		o(&cfg)
	}
	eng, err := Start(cfg, r.src)
	if err != nil {
		t.Fatal(err)
	}
	r.eng = eng
	t.Cleanup(func() { eng.Close() })
	if eng.PeerCount() != 1 {
		t.Fatalf("peer count = %d", eng.PeerCount())
	}

	// Client: a second wireguard-go device over wireguard-go's own
	// netstack, on a 127.0.0.1 UDP socket.
	ctun, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.66.2")}, nil, 1412)
	if err != nil {
		t.Fatal(err)
	}
	r.tnet = tnet
	r.client = device.NewDevice(ctun, &wgnet.UDPBind{Addr: loopback}, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	var conf []byte
	conf = appendInterfaceConfig(conf, &clientPriv, 0)
	conf = fmt.Appendf(conf, "public_key=%x\npreshared_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=10.66.67.0/24\nallowed_ip=10.66.66.1/32\n",
		serverPub[:], psk[:], eng.ListenPort())
	if err := r.client.IpcSet(string(conf)); err != nil {
		t.Fatal("client config failed")
	}
	if err := r.client.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.client.Close)
	t.Cleanup(func() { assertNoSecrets(t, r.logs.text(), r.secret...) })
	return r
}

func (r *rig) dial(port uint16, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return r.tnet.DialContext(ctx, "tcp", netip.AddrPortFrom(vip1, port).String())
}

func echoOnce(c net.Conn, msg string) error {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != msg {
		return fmt.Errorf("echo = %q", buf)
	}
	return nil
}

func TestE2E(t *testing.T) {
	r := newRig(t)

	t.Run("tcp echo via VIP", func(t *testing.T) {
		c, err := r.dial(8080, 10*time.Second) // first dial includes the handshake
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for i := range 3 {
			if err := echoOnce(c, "hello "+strconv.Itoa(i)); err != nil {
				t.Fatal(err)
			}
		}
		// Larger payload in both directions.
		big := strings.Repeat("0123456789abcdef", 64<<10/16*4)
		if err := echoOnce(c, big); err != nil {
			t.Fatal(err)
		}
		if r.eng.FlowCount("dev1") != 1 {
			t.Fatalf("flow count = %d", r.eng.FlowCount("dev1"))
		}
	})

	t.Run("tcp half-close", func(t *testing.T) {
		c, err := r.dial(8080, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte("bye")); err != nil {
			t.Fatal(err)
		}
		if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "bye" {
			t.Fatalf("after half-close read %q, %v", got, err)
		}
	})

	t.Run("ungranted and unknown ports refused", func(t *testing.T) {
		for _, p := range []uint16{9090, 7777} {
			c, err := r.dial(p, 5*time.Second)
			if err == nil {
				c.Close()
				t.Fatalf("dial port %d succeeded", p)
			}
			if !strings.Contains(err.Error(), "refused") {
				t.Logf("port %d: %v (expected a reset/refused)", p, err)
			}
		}
		if !strings.Contains(r.logs.text(), denyNotGranted) || !strings.Contains(r.logs.text(), denyNoService) {
			t.Fatal("denials not logged")
		}
	})

	t.Run("udp echo via VIP", func(t *testing.T) {
		c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(vip2, 5353))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for i := range 3 {
			msg := "ping" + strconv.Itoa(i)
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write([]byte(msg)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 100)
			n, err := c.Read(buf)
			if err != nil || string(buf[:n]) != "u:"+msg {
				t.Fatalf("udp echo %q, %v", buf[:n], err)
			}
		}
	})

	t.Run("dns via server IP", func(t *testing.T) {
		c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(srv, 53))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("q")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 100)
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != "dns:q" {
			t.Fatalf("dns forward %q, %v", buf[:n], err)
		}
	})

	t.Run("ping VIP and server", func(t *testing.T) {
		for _, dst := range []netip.Addr{vip1, srv} {
			pc, err := r.tnet.DialPingAddr(netip.Addr{}, dst)
			if err != nil {
				t.Fatal(err)
			}
			echo := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'l', 'w'} // ICMP echo request; gVisor fills id/checksum
			_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := pc.Write(echo); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 100)
			n, err := pc.Read(buf)
			pc.Close()
			if err != nil || n < 8 || buf[0] != 0 {
				t.Fatalf("ping %s: n=%d type=%d err=%v", dst, n, buf[0], err)
			}
		}
	})

	t.Run("grant removal kills flow, keeps peer", func(t *testing.T) {
		c, err := r.dial(8080, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := echoOnce(c, "x"); err != nil {
			t.Fatal(err)
		}
		before := r.eng.FlowCount("dev1") // includes the idle UDP/DNS flows
		r.src.revokeGrant("dev1", svcEcho)
		t.Cleanup(func() {
			r.src.grant("dev1", svcEcho)
			_ = r.eng.Sync()
		})
		if err := r.eng.Sync(); err != nil {
			t.Fatal(err)
		}
		if n := r.eng.FlowCount("dev1"); n != before-1 {
			t.Fatalf("flows after grant removal = %d, want %d", n, before-1)
		}
		waitClosed(t, r.echo)
		// Peer still there, so the RST reaches the client.
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("client read after kill: %v, want reset/EOF", err)
		}
		if c2, err := r.dial(8080, 5*time.Second); err == nil {
			c2.Close()
			t.Fatal("dial after grant removal succeeded")
		}
		if r.eng.PeerCount() != 1 {
			t.Fatal("peer removed on grant removal")
		}
	})

	t.Run("service deletion removes VIP", func(t *testing.T) {
		r.src.deleteService(svcUDP)
		if err := r.eng.Sync(); err != nil {
			t.Fatal(err)
		}
		if r.eng.nicAddrs[vip2] {
			t.Fatal("deleted service VIP still on NIC")
		}
	})

	t.Run("revoke kills live flow and blocks new ones", func(t *testing.T) {
		c, err := r.dial(8080, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := echoOnce(c, "before revoke"); err != nil {
			t.Fatal(err)
		}
		if r.eng.FlowCount("dev1") < 1 {
			t.Fatalf("flow count = %d", r.eng.FlowCount("dev1"))
		}
		r.src.setStatus("dev1", store.StatusRevoked)
		if err := r.eng.Sync(); err != nil {
			t.Fatal(err)
		}
		if n := r.eng.FlowCount("dev1"); n != 0 {
			t.Fatalf("flows after revoke = %d", n)
		}
		if r.eng.PeerCount() != 0 {
			t.Fatal("peer not removed")
		}
		waitClosed(t, r.echo)
		// The live connection carries no more data.
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte("after"))
		if n, err := c.Read(make([]byte, 16)); err == nil {
			t.Fatalf("read %d bytes after revoke", n)
		}
		if c2, err := r.dial(8080, 2*time.Second); err == nil {
			c2.Close()
			t.Fatal("dial after revoke succeeded")
		}
		if !strings.Contains(r.logs.text(), "peer removed") {
			t.Fatal("peer removal not logged")
		}
	})
}

func waitClosed(t *testing.T, e *tcpEcho) {
	t.Helper()
	select {
	case <-e.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("target-side connection not closed")
	}
}

// The strict rate limit applies to login-type services only, decided by
// login_protect or, when unset, by the TARGET port of a local target (not
// the exposed virtual port). Ports like 3389 cannot be bound reliably in a
// test, so the dial hook sends every dial of the service's target address
// to the echo server; all sockets stay on 127.0.0.1.
func TestStrictRateLimitLoginServicesOnly(t *testing.T) {
	cases := []struct {
		name             string
		vipPort, tgtPort uint16
		protect          *bool
		strict           bool
	}{
		{"local web UI 7862", 7862, 7862, nil, false},
		{"local RDP 3389", 3389, 3389, nil, true},
		{"local SSH 22 explicit false", 22, 22, store.Bool(false), false},
		{"local web explicit true", 7862, 7862, store.Bool(true), true},
		{"VIP 13389 to target 3389", 13389, 3389, nil, true},
		{"VIP 3389 to target 7862", 3389, 7862, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mappedRig(t, "127.0.0.1", tc.vipPort, tc.tgtPort, tc.protect, func(c *Config) { c.RateMax = 3 })
			updates, unsubscribe := r.eng.SubscribeRateWarnings()
			if updates == nil {
				t.Fatal("warning subscription refused")
			}
			defer unsubscribe()
			for i := range 3 {
				c, err := r.dial(tc.vipPort, 10*time.Second)
				if err != nil {
					t.Fatalf("dial %d: %v", i, err)
				}
				if err := echoOnce(c, "s"+strconv.Itoa(i)); err != nil {
					t.Fatalf("echo %d: %v", i, err)
				}
				c.Close()
			}
			c, err := r.dial(tc.vipPort, 5*time.Second)
			if err == nil {
				err = echoOnce(c, "last")
				c.Close()
			}
			if limited := err != nil; limited != tc.strict {
				t.Fatalf("4th connection within the window: limited=%v (%v), want %v", limited, err, tc.strict)
			}
			if warned := strings.Contains(r.logs.text(), "WARNING"); warned != tc.strict {
				t.Fatalf("rate limit warning logged=%v, want %v:\n%s", warned, tc.strict, r.logs.text())
			}
			warnings := r.eng.Status().RateWarnings
			if tc.strict {
				select {
				case <-updates:
				case <-time.After(time.Second):
					t.Fatal("strict trigger did not notify subscriber")
				}
				if len(warnings) != 1 || warnings[0].DeviceName == "" || warnings[0].ServiceName == "" || warnings[0].At.IsZero() {
					t.Fatalf("expected one usable strict warning, got %+v", warnings)
				}
				// Repeated refused connections during the cooldown must not spam
				// the warning history or extend its bound.
				if c, err := r.dial(tc.vipPort, 5*time.Second); err == nil {
					_ = echoOnce(c, "again")
					c.Close()
				}
				if got := len(r.eng.Status().RateWarnings); got != 1 {
					t.Fatalf("cooldown emitted duplicate warning: %d", got)
				}
			} else if len(warnings) != 0 {
				t.Fatalf("unexpected warning for ordinary service: %+v", warnings)
			} else {
				select {
				case <-updates:
					t.Fatal("ordinary connection produced a warning notification")
				default:
				}
			}
		})
	}
}

// A local web UI (target 127.0.0.1:7862) with the default limits takes a
// burst of 100 new connections.
func TestStrictRateLimitSkipsLocalWebBurst(t *testing.T) {
	r := mappedRig(t, "127.0.0.1", 7862, 7862, nil)
	if r.eng.cfg.RateMax >= 100 {
		t.Fatalf("default RateMax %d too high for this test", r.eng.cfg.RateMax)
	}
	for i := range 100 {
		c, err := r.dial(7862, 10*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		if err := echoOnce(c, "w"+strconv.Itoa(i)); err != nil {
			t.Fatalf("echo %d: %v", i, err)
		}
		c.Close()
	}
	if strings.Contains(r.logs.text(), "WARNING") {
		t.Fatal("local web service was rate limited")
	}
}

// mappedRig adds service "m" (vip1:vipPort -> host:tgtPort, TCP) granted
// to dev1; the dial hook sends host:tgtPort to the echo server.
func mappedRig(t *testing.T, host string, vipPort, tgtPort uint16, protect *bool, opts ...func(*Config)) *rig {
	t.Helper()
	var echoAddr string
	want := net.JoinHostPort(host, strconv.Itoa(int(tgtPort)))
	opts = append(opts, func(c *Config) {
		c.dialHook = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr != want {
				return nil, fmt.Errorf("unexpected dial %s", addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", echoAddr)
		}
	})
	r := newRig(t, opts...)
	echoAddr = r.echo.ln.Addr().String()
	r.src.addService(store.Service{ID: "m", Name: "mapped", VirtualIP: vip1, Port: vipPort, Proto: store.TCP,
		TargetHost: host, TargetPort: tgtPort, LoginProtect: protect})
	r.src.grant("dev1", "m")
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	return r
}

// A web-type service on another host opens many short connections and is
// not login-type, so it is not rate limited.
func TestRateLimitSkipsRemoteTargets(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.isLocal = func(string) bool { return false } // svcEcho counts as another host
	})
	if r.eng.cfg.RateMax >= 100 {
		t.Fatalf("default RateMax %d too high for this test", r.eng.cfg.RateMax)
	}
	for i := range 100 {
		c, err := r.dial(8080, 10*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		if err := echoOnce(c, "w"+strconv.Itoa(i)); err != nil {
			t.Fatalf("echo %d: %v", i, err)
		}
		c.Close()
	}
	if strings.Contains(r.logs.text(), "WARNING") {
		t.Fatal("remote target was rate limited")
	}
}

func TestDNSRateLimitPerDevice(t *testing.T) {
	r := newRig(t, func(c *Config) { c.DNSRateMax = 3; c.DNSRateWindow = time.Minute })
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(srv, 53))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	query := func(q string, wait time.Duration) (string, error) {
		_ = c.SetDeadline(time.Now().Add(wait))
		if _, err := c.Write([]byte(q)); err != nil {
			return "", err
		}
		buf := make([]byte, 100)
		n, err := c.Read(buf)
		return string(buf[:n]), err
	}
	for i := range 3 {
		q := "q" + strconv.Itoa(i)
		if got, err := query(q, 10*time.Second); err != nil || got != "dns:"+q {
			t.Fatalf("query %d: %q, %v", i, got, err)
		}
	}
	for i := 3; i < 5; i++ {
		if got, err := query("q"+strconv.Itoa(i), time.Second); err == nil {
			t.Fatalf("query %d over the limit answered: %q", i, got)
		}
	}
	if n := strings.Count(r.logs.text(), "DNS queries within"); n != 1 {
		t.Fatalf("%d DNS limit warnings, want 1", n)
	}
	// Services are not affected by the DNS limit.
	s, err := r.dial(8080, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := echoOnce(s, "still"); err != nil {
		t.Fatal(err)
	}
}

func TestFlowCapPerDevice(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MaxFlowsPerDevice = 2 })
	var held []net.Conn
	for i := range 2 {
		c, err := r.dial(8080, 10*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		defer c.Close()
		if err := echoOnce(c, "hold"); err != nil { // registered once data flows
			t.Fatal(err)
		}
		held = append(held, c)
	}
	for i := range 2 {
		if c, err := r.dial(8080, 3*time.Second); err == nil {
			c.Close()
			t.Fatalf("dial %d over the flow cap succeeded", i)
		}
	}
	// UDP (and DNS) count against the same cap.
	u, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(vip2, 5353))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	_ = u.SetDeadline(time.Now().Add(time.Second))
	_, _ = u.Write([]byte("x"))
	if _, err := u.Read(make([]byte, 16)); err == nil {
		t.Fatal("udp flow over the cap answered")
	}
	if n := strings.Count(r.logs.text(), "live flows (cap)"); n != 1 {
		t.Fatalf("%d flow-cap warnings, want 1", n)
	}
	held[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for r.eng.FlowCount("dev1") >= 2 {
		if time.Now().After(deadline) {
			t.Fatal("closed flow not removed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	c, err := r.dial(8080, 5*time.Second)
	if err != nil {
		t.Fatalf("dial after a flow closed: %v", err)
	}
	defer c.Close()
	if err := echoOnce(c, "again"); err != nil {
		t.Fatal(err)
	}
}

// An ICMP port unreachable from a UDP target (nothing listening yet) must
// not end the association; on Windows it would surface as WSAECONNRESET.
func TestUDPTransientUnreachable(t *testing.T) {
	r := newRig(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	pc.Close() // now closed: datagrams to it draw ICMP port unreachable
	vip := netip.MustParseAddr("10.66.67.9")
	r.src.addService(store.Service{ID: "late", Name: "Late", VirtualIP: vip, Port: 7000, Proto: store.UDP, TargetHost: "127.0.0.1", TargetPort: port})
	r.src.grant("dev1", "late")
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(vip, 7000))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, m := range []string{"a1", "a2"} {
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte(m)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 16)); err == nil {
			t.Fatal("reply from a closed port")
		}
	}
	if strings.Contains(r.logs.text(), `"Late" via`) {
		t.Fatalf("udp flow ended after ICMP unreachable:\n%s", r.logs.text())
	}
	if r.eng.FlowCount("dev1") != 1 {
		t.Fatalf("flow count = %d, want 1", r.eng.FlowCount("dev1"))
	}
	ln, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Skipf("port %d taken meanwhile: %v", port, err)
	}
	defer ln.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := ln.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = ln.WriteTo(append([]byte("u:"), buf[:n]...), a)
		}
	}()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "u:b" {
		t.Fatalf("after target came up: %q, %v", buf[:n], err)
	}
}

// A local service configured with this host's own address (here the
// stand-in name "lanhost.test") that refuses on 127.0.0.1 is reached at its
// configured address; the switch is logged once and the rate limit still
// applies. The dial hook keeps every socket on 127.0.0.1: the primary dial
// goes to a closed 127.0.0.1 port (a real "connection refused"), the
// configured address to the echo server.
func TestLocalFallbackToConfiguredAddress(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	closed.Close()
	var primary atomic.Int32
	var echoAddr string
	r := newRig(t, func(c *Config) {
		c.RateMax = 3
		c.isLocal = func(h string) bool { return h == "127.0.0.1" || h == "localhost" || h == "lanhost.test" }
		c.dialHook = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			switch {
			case addr == "127.0.0.1:"+portOf(echoAddr): // the local dial of "lan"
				primary.Add(1)
				return d.DialContext(ctx, "tcp", closedAddr)
			case strings.HasPrefix(addr, "lanhost.test:"):
				return d.DialContext(ctx, "tcp", echoAddr)
			}
			return nil, fmt.Errorf("unexpected dial %s", addr)
		}
	})
	echoAddr = r.echo.ln.Addr().String()
	r.src.addService(store.Service{ID: "lan", Name: "LAN-only", VirtualIP: vip1, Port: 8443, Proto: store.TCP, TargetHost: "lanhost.test", TargetPort: r.echo.port(),
		LoginProtect: store.Bool(true)}) // login-type, so the strict limit must survive the fallback
	r.src.grant("dev1", "lan")
	r.src.revokeGrant("dev1", svcEcho) // svcEcho shares the echo port
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		c, err := r.dial(8443, 15*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		if err := echoOnce(c, "lan"+strconv.Itoa(i)); err != nil {
			t.Fatalf("echo %d: %v", i, err)
		}
		c.Close()
	}
	if c, err := r.dial(8443, 5*time.Second); err == nil {
		c.Close()
		t.Fatal("4th dial within the window succeeded: fallback bypassed the rate limit")
	}
	logs := r.logs.text()
	if n := strings.Count(logs, "using its configured address lanhost.test:"); n != 1 {
		t.Fatalf("fallback logged %d times, want 1:\n%s", n, logs)
	}
	if !strings.Contains(logs, "WARNING") {
		t.Fatal("rate limit warning not logged")
	}
	if n := primary.Load(); n != 1 {
		t.Fatalf("127.0.0.1 dialed %d times, want 1 (fallback preferred after the first refusal)", n)
	}
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

func TestStartRejectsBadConfig(t *testing.T) {
	cfg := DefaultConfig(store.DefaultSettings())
	cfg.ListenAddr = loopback // never a wildcard socket in tests (firewall prompt)
	if _, err := Start(cfg, newFakeSource()); err == nil {
		t.Fatal("start without private key succeeded")
	}
	cfg.PrivateKey, _ = mustKeyPair(t)
	cfg.MTU = 9000
	if _, err := Start(cfg, newFakeSource()); err == nil {
		t.Fatal("bad MTU accepted")
	}
}

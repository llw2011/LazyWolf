package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/engine"
	"lazywolf/internal/keys"
	"lazywolf/internal/secret"
	"lazywolf/internal/store"
)

// Everything here listens on 127.0.0.1 only: an in-process LazyWolf
// engine and a client tunnel talk WireGuard over loopback UDP.

type e2eSource struct{ v store.EngineView }

func (s *e2eSource) EngineView() store.EngineView {
	v := s.v
	v.PSKs = map[string]keys.PresharedKey{}
	for id, k := range s.v.PSKs {
		v.PSKs[id] = k
	}
	return v
}

type syncLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *syncLog) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *syncLog) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

type e2eRig struct {
	conf    []byte // client .conf
	secrets [][]byte
	eng     *engine.Engine
	engLog  *syncLog
}

func echoServer(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c) // until the client half-closes
				c.Close()
			}()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

// udpEchoServer answers each datagram with "u:" + payload.
func udpEchoServer(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 70000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			_, _ = pc.WriteTo(append([]byte("u:"), buf[:n]...), from)
		}
	}()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

// newE2E starts an engine with device 10.66.66.2 granted 10.66.67.2:80
// (TCP) and 10.66.67.2:5353 (UDP) but not 10.66.67.3:80 or
// 10.66.67.3:5353 (all point at local echo servers).
func newE2E(t *testing.T) *e2eRig {
	t.Helper()
	echo := echoServer(t)
	uecho := udpEchoServer(t)
	serverPriv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPub, _ := serverPriv.PublicKey()
	clientPriv, _ := keys.NewPrivateKey()
	clientPub, _ := clientPriv.PublicKey()
	psk, _ := keys.NewPresharedKey()
	r := &e2eRig{engLog: &syncLog{}, secrets: [][]byte{bytes.Clone(serverPriv[:]), bytes.Clone(clientPriv[:]), bytes.Clone(psk[:])}}
	src := &e2eSource{v: store.EngineView{Generation: 1, Settings: store.DefaultSettings(), PSKs: map[string]keys.PresharedKey{"d1": psk}}}
	src.v.Devices = []store.Device{{ID: "d1", Name: "e2e", TunnelIP: netip.MustParsePrefix("10.66.66.2/32"), Status: store.StatusActive, PublicKey: clientPub.String()}}
	src.v.Services = []store.Service{
		{ID: "web", Name: "Web", VirtualIP: netip.MustParseAddr("10.66.67.2"), Port: 80, Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: echo},
		{ID: "nope", Name: "Ungranted", VirtualIP: netip.MustParseAddr("10.66.67.3"), Port: 80, Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: echo},
		{ID: "uweb", Name: "UEcho", VirtualIP: netip.MustParseAddr("10.66.67.2"), Port: 5353, Proto: store.UDP, TargetHost: "127.0.0.1", TargetPort: uecho},
		{ID: "unope", Name: "UNope", VirtualIP: netip.MustParseAddr("10.66.67.3"), Port: 5353, Proto: store.UDP, TargetHost: "127.0.0.1", TargetPort: uecho},
	}
	src.v.Grants = []store.Grant{{DeviceID: "d1", ServiceID: "web"}, {DeviceID: "d1", ServiceID: "uweb"}}
	cfg := engine.DefaultConfig(store.DefaultSettings())
	cfg.ListenAddr = netip.MustParseAddr("127.0.0.1")
	cfg.ListenPort = 0
	cfg.PrivateKey = serverPriv
	cfg.DNSUpstream = netip.MustParseAddrPort("127.0.0.1:9") // unused
	cfg.Logf = r.engLog.logf
	r.eng, err = engine.Start(cfg, src)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.eng.Close() })
	r.conf = fmt.Appendf(nil, "[Interface]\nPrivateKey = %s\nAddress = 10.66.66.2/32\nDNS = 10.66.66.1\nMTU = 1412\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 10.66.66.1/32, 10.66.67.0/24\nPersistentKeepalive = 25\n",
		clientPriv.AppendBase64(nil), serverPub.String(), psk.AppendBase64(nil), r.eng.ListenPort())
	return r
}

func (r *e2eRig) profile(t *testing.T) (*Profile, *Secrets) {
	t.Helper()
	c, err := ParseConf(r.conf)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Zero()
	p, err := NewProfile("e2e", &c)
	if err != nil {
		t.Fatal(err)
	}
	return p, &Secrets{PrivateKey: c.PrivateKey, PresharedKey: c.PresharedKey, HasPSK: c.HasPSK}
}

// assertNoSecrets fails if any key appears (hex or base64) in text.
func (r *e2eRig) assertNoSecrets(t *testing.T, what, text string) {
	t.Helper()
	for _, k := range r.secrets {
		for _, form := range []string{hex.EncodeToString(k), base64.StdEncoding.EncodeToString(k)} {
			if strings.Contains(text, form) {
				t.Fatalf("%s contains key material", what)
			}
		}
	}
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	waitForD(t, 10*time.Second, what, cond)
}

func waitForD(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestTunnelE2E(t *testing.T) {
	r := newE2E(t)
	p, s := r.profile(t)
	granted := freePort(t)
	ungranted := freePort(t)
	if err := p.AddForward(mustForward(t, fmt.Sprintf("%d=10.66.67.2:80", granted))); err != nil {
		t.Fatal(err)
	}
	logs := &syncLog{}
	statusDir := t.TempDir()
	opt := RunOptions{
		Extra:       []Forward{mustForward(t, fmt.Sprintf("127.0.0.1:%d=10.66.67.3:80", ungranted))},
		BindAddr:    netip.MustParseAddr("127.0.0.1"),
		Logf:        logs.logf,
		Verbose:     true,
		StatusDelay: 20 * time.Millisecond,
		DialTimeout: 5 * time.Second,
	}

	// Targets outside AllowedIPs or at the own address never start.
	for _, bad := range []string{"10.99.0.1:80", "10.66.66.2:80"} {
		o := opt
		o.Extra = []Forward{mustForward(t, fmt.Sprintf("%d=%s", freePort(t), bad))}
		if tn, err := StartTunnel(context.Background(), p, s, t.TempDir(), o); err == nil {
			tn.Close()
			t.Fatalf("forward to %s started", bad)
		}
	}

	tn, err := StartTunnel(context.Background(), p, s, statusDir, opt)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	s.Zero()

	// Hardening: the netstack takes only packets for its own address.
	self := netip.MustParseAddr("10.66.66.2")
	if tn.tun.Accept == nil || !tn.tun.Accept(self, 6) || tn.tun.Accept(self, 17) || tn.tun.Accept(self, 1) ||
		tn.tun.Accept(netip.MustParseAddr("10.66.66.3"), 6) || tn.tun.Accept(netip.MustParseAddr("10.66.67.2"), 6) {
		t.Fatal("netstack accepts foreign destinations")
	}
	if tn.LocalPort() == 0 || tn.LocalPort() == r.eng.ListenPort() {
		t.Fatalf("local UDP port %d", tn.LocalPort())
	}

	// Granted: echo round trip, then half-close: the reply still arrives.
	c, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", granted))
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("lazywolf-"), 20000) // 180 KB
	go func() {
		_, _ = c.Write(payload)
		_ = c.(*net.TCPConn).CloseWrite()
	}()
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo through forward: %d/%d bytes, %v", len(got), len(payload), err)
	}
	c.Close()
	if !tn.Connected() {
		t.Fatal("not connected after traffic")
	}
	waitFor(t, "granted counters", func() bool {
		st := tn.ForwardStats()
		return st[0].Total == 1 && st[0].Active == 0 && st[0].Failed == 0
	})

	// Ungranted: the server resets, so the local connection fails with no data.
	u, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", ungranted))
	if err != nil {
		t.Fatal(err)
	}
	_ = u.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, rerr := u.Read(make([]byte, 16))
	u.Close()
	if n != 0 || rerr == nil || os.IsTimeout(rerr) {
		t.Fatalf("ungranted forward: n=%d err=%v", n, rerr)
	}
	waitFor(t, "ungranted counters", func() bool { st := tn.ForwardStats(); return st[1].Failed == 1 && st[1].Active == 0 })

	// status.json catches up (batched) and is key-free.
	waitFor(t, "status.json", func() bool {
		ls, err := ReadLive(statusDir)
		return err == nil && ls.Connected && len(ls.Forwards) == 2 && ls.Forwards[0].Total == 1 && ls.Forwards[1].Failed == 1
	})
	raw, _ := os.ReadFile(filepath.Join(statusDir, StatusFile))
	r.assertNoSecrets(t, "status.json", string(raw))

	if err := tn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(statusDir, StatusFile)); !os.IsNotExist(err) {
		t.Fatalf("status.json survives Close: %v", err)
	}
	if c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", granted), time.Second); err == nil {
		c.Close()
		t.Fatal("forward still listening after Close")
	}
	text := logs.text()
	for _, want := range []string{"handshake with 127.0.0.1:", "listening", "10.66.67.3:80"} {
		if !strings.Contains(text, want) {
			t.Errorf("client log lacks %q:\n%s", want, text)
		}
	}
	r.assertNoSecrets(t, "client log", text)
	r.assertNoSecrets(t, "engine log", r.engLog.text())
}

// TestRunLifecycle drives Run end to end: import, lock, live status,
// remove refused while running, clean stop on cancel.
func TestRunLifecycle(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	r := newE2E(t)
	data := t.TempDir()
	if _, err := Import(data, "e2e", r.conf); err != nil {
		t.Fatal(err)
	}
	dir, _ := Dir(data, "e2e")
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan struct{})
	signalReady := sync.OnceFunc(func() { close(ready) })
	// Run acquires the profile lock before decrypting keys or binding TCP.
	// Wait for its actual forward instead of racing startup on slow hosts.
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("client still holding the test profile")
		}
	})
	logs := &syncLog{}
	go func() {
		defer close(done)
		done <- Run(ctx, data, "e2e", RunOptions{
			Extra:       []Forward{mustForward(t, fmt.Sprintf("%d=10.66.67.2:80", port))},
			BindAddr:    netip.MustParseAddr("127.0.0.1"),
			Logf:        logs.logf,
			StatusDelay: 20 * time.Millisecond,
			OnStatus: func(live LiveStatus) {
				if len(live.Forwards) == 1 {
					signalReady()
				}
			},
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run exited before listening: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("forward did not start")
	}
	if ok, err := Running(dir); err != nil || !ok {
		t.Fatalf("missing profile lock after startup: %v", err)
	}
	if err := Run(context.Background(), data, "e2e", RunOptions{}); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("second run: %v", err)
	}
	if err := Remove(data, "e2e"); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("remove while running: %v", err)
	}
	c, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("ping"))
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	waitFor(t, "live status", func() bool {
		ls, err := ReadLive(dir)
		return err == nil && ls.Connected && ls.PID == os.Getpid() && len(ls.Forwards) == 1 && ls.Forwards[0].Active == 1
	})
	var out bytes.Buffer
	lp, err := Load(data, "e2e")
	if err != nil {
		t.Fatal(err)
	}
	WriteStatus(&out, dir, lp, true)
	if !strings.Contains(out.String(), "connected") || !strings.Contains(out.String(), "active 1, total 1") {
		t.Fatalf("status:\n%s", out.String())
	}
	r.assertNoSecrets(t, "client status", out.String())
	c.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
	if ok, _ := Running(dir); ok {
		t.Fatal("lock still held")
	}
	if err := Remove(data, "e2e"); err != nil {
		t.Fatal(err)
	}
	names, _ := List(data)
	if slices.Contains(names, "e2e") {
		t.Fatal("profile survives remove")
	}
}

// TestEndpointRotationE2E: endpoint #1 is a dead loopback port, #2 the
// engine. wireguard-go's first retry line (~5 s) arms the (shortened)
// backoff; it moves the peer to #2, where the next initiation completes.
func TestEndpointRotationE2E(t *testing.T) {
	r := newE2E(t)
	p, s := r.profile(t)
	// Own the first endpoint as UDP for the entire test. A free TCP port
	// could already belong to an unrelated UDP listener on the same number.
	deadSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deadSocket.Close() })
	dead := deadSocket.LocalAddr().String() // deliberately never responds
	live := p.Endpoints[0]
	p.Endpoints = []string{dead, live}
	port := freePort(t)
	if err := p.AddForward(mustForward(t, fmt.Sprintf("%d=10.66.67.2:80", port))); err != nil {
		t.Fatal(err)
	}
	logs := &syncLog{}
	statusDir := t.TempDir()
	tn, err := StartTunnel(context.Background(), p, s, statusDir, RunOptions{
		BindAddr:    netip.MustParseAddr("127.0.0.1"),
		Logf:        logs.logf,
		Verbose:     true,
		StatusDelay: 20 * time.Millisecond,
		DialTimeout: 30 * time.Second,
		backoff:     []time.Duration{300 * time.Millisecond}, // tests only
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	s.Zero()
	if st := tn.State(); st.Index != 1 || st.Count != 2 {
		t.Fatalf("starts at %+v", st)
	}

	// Traffic through the forward rides out the rotation.
	c, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("rotate"))
	_ = c.SetReadDeadline(time.Now().Add(40 * time.Second))
	buf := make([]byte, 6)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "rotate" {
		t.Fatalf("echo after rotation: %q %v\n%s", buf, err, logs.text())
	}
	if !tn.Connected() {
		t.Fatal("not connected")
	}
	if st := tn.State(); st.Index != 2 || st.Endpoint != live || st.Step != 0 || !st.Next.IsZero() {
		t.Fatalf("after handshake: %+v", st)
	}
	waitFor(t, "status.json", func() bool {
		ls, err := ReadLive(statusDir)
		return err == nil && ls.Connected && ls.EndpointIndex == 2 && ls.EndpointCount == 2 && ls.Endpoint == live && !ls.GaveUp && ls.NextAttempt.IsZero()
	})
	text := logs.text()
	for _, want := range []string{
		"no handshake response from " + dead,
		"client: endpoint " + dead + " (" + dead + ") -> " + live + " (" + live + ") (no handshake after 300ms",
		"handshake with " + live,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("client log lacks %q:\n%s", want, text)
		}
	}
	r.assertNoSecrets(t, "client log", text)
}

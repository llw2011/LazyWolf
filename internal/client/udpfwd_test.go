package client

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// relayGoroutines counts live UDP relay goroutines (read loops and
// session reply loops) from the full goroutine dump: a goleak-style
// check that ignores the engine's own flows.
func relayGoroutines() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	for n == len(buf) { // possibly truncated: grow and retry
		buf = make([]byte, 2*len(buf))
		n = runtime.Stack(buf, true)
	}
	// One count per goroutine block, on its first udpRelay frame.
	count := 0
	for _, g := range strings.Split(string(buf[:n]), "\n\n") {
		for _, line := range strings.Split(g, "\n") {
			// A frame line, not "created by ...".
			if strings.HasPrefix(line, "lazywolf/internal/client.(*udpRelay).") {
				count++
				break
			}
		}
	}
	return count
}

// udpRoundTrip sends msg from c and waits up to d for one reply.
// waitRelays waits (test-side only) until the relay goroutine count is
// base+want: a goroutine just started may not show its frame yet.
func waitRelays(t *testing.T, base, want int, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := relayGoroutines() - base
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay goroutines = %d, want %s", got, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func udpRoundTrip(c *net.UDPConn, msg []byte, d time.Duration) ([]byte, error) {
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 70000)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func dialLocalUDP(t *testing.T, port uint16) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestUDPForwardE2E(t *testing.T) {
	r := newE2E(t)
	p, s := r.profile(t)
	granted := freeUDPPort(t)
	ungranted := freeUDPPort(t)
	// A TCP forward on the same port number as the UDP one: both open.
	if err := p.AddForward(mustForward(t, fmt.Sprintf("udp:%d=10.66.67.2:5353", granted))); err != nil {
		t.Fatal(err)
	}
	if err := p.AddForward(mustForward(t, fmt.Sprintf("%d=10.66.67.2:80", granted))); err != nil {
		t.Fatal(err)
	}
	logs := &syncLog{}
	statusDir := t.TempDir()
	base := relayGoroutines()
	tn, err := StartTunnel(context.Background(), p, s, statusDir, RunOptions{
		Extra:       []Forward{mustForward(t, fmt.Sprintf("udp:127.0.0.1:%d=10.66.67.3:5353", ungranted))},
		BindAddr:    netip.MustParseAddr("127.0.0.1"),
		Logf:        logs.logf,
		StatusDelay: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	s.Zero()
	self := netip.MustParseAddr("10.66.66.2")
	if !tn.tun.Accept(self, 17) || !tn.tun.Accept(self, 6) || tn.tun.Accept(self, 1) || tn.tun.Accept(netip.MustParseAddr("10.66.67.2"), 17) {
		t.Fatal("netstack accept filter with a UDP forward")
	}
	waitRelays(t, base, 2, "2 read loops after start")

	// Two local senders: each gets its own session and its own replies.
	a, b := dialLocalUDP(t, granted), dialLocalUDP(t, granted)
	var sent uint64
	for i := range 3 {
		for _, c := range []*net.UDPConn{a, b} {
			msg := fmt.Appendf(nil, "%s-%d", c.LocalAddr(), i)
			sent += uint64(len(msg))
			got, err := udpRoundTrip(c, msg, 15*time.Second)
			if err != nil || !bytes.Equal(got, append([]byte("u:"), msg...)) {
				t.Fatalf("udp echo %q: %q %v\n%s", msg, got, err, logs.text())
			}
		}
	}
	// Larger than the tunnel MTU: fragmented in the netstacks.
	big := bytes.Repeat([]byte("W"), 8000)
	if got, err := udpRoundTrip(a, big, 15*time.Second); err != nil || !bytes.Equal(got, append([]byte("u:"), big...)) {
		t.Fatalf("8000-byte datagram: %d bytes, %v", len(got), err)
	}
	// The receiver can run before WriteToUDPAddrPort returns to the relay
	// and the final 8002 reply bytes are accounted for.
	sent += uint64(len(big))
	waitForD(t, 2*time.Second, "UDP forwarding counters", func() bool {
		stats := tn.ForwardStats()[0]
		return stats.BytesUp >= sent && stats.BytesDown >= sent+2*7
	})
	st := tn.ForwardStats()
	if st[0].Proto != "udp" || st[0].Active != 2 || st[0].Total != 2 || st[0].Failed != 0 || st[0].Dropped != 0 || st[0].BytesUp != sent || st[0].BytesDown != sent+2*7 {
		t.Fatalf("udp stats %+v", st[0])
	}
	if st[1].Proto != "tcp" {
		t.Fatalf("tcp forward on the same port: %+v", st[1])
	}
	// The TCP forward on the same port number works too.
	tc, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", granted))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tc.Write([]byte("tcp"))
	_ = tc.SetReadDeadline(time.Now().Add(15 * time.Second))
	tb := make([]byte, 3)
	if _, err := tc.Read(tb); err != nil || string(tb) != "tcp" {
		t.Fatalf("tcp echo beside udp: %q %v", tb, err)
	}
	tc.Close()

	// Ungranted: the server drops the datagram; no reply, nothing down.
	un := dialLocalUDP(t, ungranted)
	if got, err := udpRoundTrip(un, []byte("nope"), time.Second); err == nil {
		t.Fatalf("ungranted udp answered %q", got)
	}
	waitFor(t, "engine deny line", func() bool {
		return strings.Contains(r.engLog.text(), "denied udp \"e2e\" (10.66.66.2) -> 10.66.67.3:5353: ")
	})
	if st := tn.ForwardStats()[2]; st.BytesDown != 0 || st.BytesUp != 4 || st.Active != 1 {
		t.Fatalf("ungranted stats %+v", st)
	}

	// status.json (schema 3+) carries the UDP counters.
	waitFor(t, "status.json", func() bool {
		ls, err := ReadLive(statusDir)
		return err == nil && ls.Schema == LiveSchema && len(ls.Forwards) == 3 && ls.Forwards[0].Proto == "udp" && ls.Forwards[0].Active == 2 &&
			ls.Forwards[0].BytesDown > 0 && ls.Forwards[2].Proto == "udp" && ls.Forwards[2].BytesUp == 4
	})
	var out bytes.Buffer
	ls, _ := ReadLive(statusDir)
	writeLive(&out, ls, time.Now())
	if !strings.Contains(out.String(), fmt.Sprintf("udp 127.0.0.1:%d -> 10.66.67.2:5353  sessions 2, total 2, failed 0, dropped 0,", granted)) {
		t.Fatalf("client status:\n%s", out.String())
	}
	raw, _ := os.ReadFile(statusDir + string(os.PathSeparator) + StatusFile)
	r.assertNoSecrets(t, "status.json", string(raw))

	// Close ends every session and relay goroutine.
	waitRelays(t, base, 2+3, "2 read loops + 3 sessions before Close")
	if err := tn.Close(); err != nil {
		t.Fatal(err)
	}
	waitRelays(t, base, 0, "0 after Close")
	for i, f := range tn.fwds {
		if f.udp != nil && (f.udp.liveSessions() != 0 || f.active.Load() != 0) {
			t.Fatalf("forward %d keeps sessions after Close", i)
		}
	}
	if pc, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", granted)); err != nil {
		t.Fatalf("udp listen port not released: %v", err)
	} else {
		pc.Close()
	}
	r.assertNoSecrets(t, "client log", logs.text())
}

func TestUDPForwardIdleAndCap(t *testing.T) {
	r := newE2E(t)
	p, s := r.profile(t)
	port := freeUDPPort(t)
	logs := &syncLog{}
	base := relayGoroutines()
	tn, err := StartTunnel(context.Background(), p, s, "", RunOptions{
		Extra:          []Forward{mustForward(t, fmt.Sprintf("udp:%d=10.66.67.2:5353", port))},
		BindAddr:       netip.MustParseAddr("127.0.0.1"),
		Logf:           logs.logf,
		StatusDelay:    20 * time.Millisecond,
		UDPIdleTimeout: 700 * time.Millisecond,
		MaxUDPSessions: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	s.Zero()
	fw := tn.fwds[0]
	a, b, c := dialLocalUDP(t, port), dialLocalUDP(t, port), dialLocalUDP(t, port)
	for _, x := range []*net.UDPConn{a, b} {
		if got, err := udpRoundTrip(x, []byte("hi"), 15*time.Second); err != nil || string(got) != "u:hi" {
			t.Fatalf("echo: %q %v", got, err)
		}
	}
	// Cap: a third sender is dropped (counted, logged once) while two live.
	if got, err := udpRoundTrip(c, []byte("third"), 300*time.Millisecond); err == nil {
		t.Fatalf("third sender over the cap answered %q", got)
	}
	if fw.dropped.Load() == 0 || fw.total.Load() != 2 || fw.udp.liveSessions() != 2 {
		t.Fatalf("over cap: dropped %d total %d live %d", fw.dropped.Load(), fw.total.Load(), fw.udp.liveSessions())
	}
	if !strings.Contains(logs.text(), "2 live sessions (cap)") {
		t.Fatalf("no cap log:\n%s", logs.text())
	}
	// Idle: both sessions expire by their one-shot timers.
	waitFor(t, "idle expiry", func() bool { return fw.udp.liveSessions() == 0 && fw.active.Load() == 0 })
	waitRelays(t, base, 1, "only the read loop after idle")
	// Traffic keeps a session alive past the idle limit.
	start := time.Now()
	for time.Since(start) < 1500*time.Millisecond {
		if got, err := udpRoundTrip(c, []byte("keep"), 15*time.Second); err != nil || string(got) != "u:keep" {
			t.Fatalf("after expiry: %q %v", got, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if fw.total.Load() != 3 || fw.udp.liveSessions() != 1 {
		t.Fatalf("busy session: total %d live %d", fw.total.Load(), fw.udp.liveSessions())
	}
	if err := tn.Close(); err != nil {
		t.Fatal(err)
	}
	waitRelays(t, base, 0, "0 after Close")
}

// TestUDPForwardGoneSender: replies to local senders that have closed
// their sockets are written (the ICMP port unreachable, if the OS reports
// it at all, is a transient read error that is skipped), nothing is
// counted as dropped, and the forward keeps serving other senders.
func TestUDPForwardGoneSender(t *testing.T) {
	r := newE2E(t)
	p, s := r.profile(t)
	port := freeUDPPort(t)
	tn, err := StartTunnel(context.Background(), p, s, "", RunOptions{
		Extra:    []Forward{mustForward(t, fmt.Sprintf("udp:%d=10.66.67.2:5353", port))},
		BindAddr: netip.MustParseAddr("127.0.0.1"),
		Logf:     (&syncLog{}).logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	s.Zero()
	fw := tn.fwds[0]
	keep := dialLocalUDP(t, port)
	if got, err := udpRoundTrip(keep, []byte("warm"), 15*time.Second); err != nil || string(got) != "u:warm" {
		t.Fatalf("warm-up: %q %v", got, err)
	}
	for i := range 5 {
		gone := dialLocalUDP(t, port)
		if _, err := gone.Write(fmt.Appendf(nil, "bye-%d", i)); err != nil {
			t.Fatal(err)
		}
		gone.Close() // before the reply comes back through the tunnel
	}
	waitFor(t, "replies to gone senders", func() bool { return fw.bytesDown.Load() >= uint64(len("u:warm")+5*len("u:bye-0")) })
	if got, err := udpRoundTrip(keep, []byte("still"), 15*time.Second); err != nil || string(got) != "u:still" {
		t.Fatalf("after gone senders: %q %v", got, err)
	}
	if d := fw.dropped.Load(); d != 0 {
		t.Fatalf("dropped %d for replies to gone senders, want 0", d)
	}
}

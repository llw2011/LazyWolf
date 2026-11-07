package lwmobile

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type recordingGuard struct {
	calls       atomic.Int32
	systemCalls atomic.Int32
	denyAt      int32
}

func (g *recordingGuard) ProtectSocket(fd int) bool {
	return fd >= 0 && g.calls.Add(1) != g.denyAt
}
func (g *recordingGuard) LookupPhysicalIPv4(string) string {
	g.systemCalls.Add(1)
	return "192.0.2.41"
}

func TestGuardedBindReopenAndPartialFailure(t *testing.T) {
	g := &recordingGuard{}
	b := &guardedBind{guard: g}
	var first *net.UDPConn
	// Exercise both Open stages with separate real loopback sockets. The test
	// never binds an IPv6 or wildcard OS address.
	listen := func(family, _ string, _ uint16) (*net.UDPConn, error) {
		s, err := b.listen("udp4", "127.0.0.1", 0)
		if family == "udp4" {
			first = s
		}
		return s, err
	}
	for i := range 2 {
		fns, _, err := b.open(0, listen)
		if err != nil || len(fns) != 2 || g.calls.Load() != int32(2*(i+1)) {
			t.Fatalf("open %d: %v", i, err)
		}
		if err = b.Close(); err != nil {
			t.Fatal(err)
		}
	}
	g.denyAt = 6
	fns, _, err := b.open(0, listen)
	if !errors.Is(err, errProtect) || len(fns) != 0 || b.v4 != nil || b.v6 != nil {
		t.Fatal("partially protected bind was published")
	}
	if first == nil {
		t.Fatal("did not exercise second socket failure")
	}
	if _, err = first.WriteToUDPAddrPort([]byte{0}, netip.MustParseAddrPort("127.0.0.1:9")); !errors.Is(err, net.ErrClosed) {
		t.Fatal("first socket left open")
	}
}

func TestGuardedSystemResolverAndLiteral(t *testing.T) {
	g := &recordingGuard{}
	resolve := guardedResolver(g)
	for _, ep := range []string{"edge.example:51888", "192.0.2.41:51888"} {
		ap, err := resolve(context.Background(), ep, netip.AddrPort{})
		if err != nil || ap != netip.MustParseAddrPort("192.0.2.41:51888") {
			t.Fatalf("wrong physical answer: %v", err)
		}
	}
	if g.systemCalls.Load() != 1 || g.calls.Load() != 0 {
		t.Fatal("literal endpoint triggered a DNS lookup")
	}
}

type blockedPhysicalDNS struct {
	recordingGuard
	started, release chan struct{}
}

func (g *blockedPhysicalDNS) LookupPhysicalIPv4(string) string {
	close(g.started)
	<-g.release
	return "192.0.2.41"
}

func TestGuardedSystemLookupCancelsBeforePlatformCallback(t *testing.T) {
	g := &blockedPhysicalDNS{started: make(chan struct{}), release: make(chan struct{})}
	defer close(g.release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := guardedResolver(g)(ctx, "edge.example:51888", netip.AddrPort{}); done <- err }()
	<-g.started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("stop waited on an uncancellable platform lookup")
	}
}

func TestGuardedCustomResolverProtectsUDPAndTCP(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	address := tcp.Addr().(*net.TCPAddr).AddrPort()
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	reply := func(packet []byte, truncated bool) ([]byte, error) {
		var query dnsmessage.Message
		if err := query.Unpack(packet); err != nil {
			return nil, err
		}
		response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true, Truncated: truncated}, Questions: query.Questions}
		if !truncated {
			response.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 42}}}}
		}
		return response.Pack()
	}
	served := make(chan error, 2)
	go func() {
		b := make([]byte, 2048)
		n, peer, err := udp.ReadFromUDP(b)
		if err == nil {
			var out []byte
			out, err = reply(b[:n], true)
			if err == nil {
				_, err = udp.WriteToUDP(out, peer)
			}
		}
		served <- err
	}()
	go func() {
		c, err := tcp.Accept()
		if err == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			var n uint16
			err = binary.Read(c, binary.BigEndian, &n)
			if err == nil {
				b := make([]byte, n)
				_, err = io.ReadFull(c, b)
				if err == nil {
					var out []byte
					out, err = reply(b, false)
					if err == nil {
						out = append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)
						_, err = c.Write(out)
					}
				}
			}
		}
		served <- err
	}()
	g := &recordingGuard{}
	ap, err := guardedResolver(g)(context.Background(), "edge.example.:51888", address)
	if err != nil || ap != netip.MustParseAddrPort("192.0.2.42:51888") {
		t.Fatalf("custom DNS failed: %v", err)
	}
	for range 2 {
		if err := <-served; err != nil {
			t.Fatal(err)
		}
	}
	if g.calls.Load() != 2 || g.systemCalls.Load() != 0 {
		t.Fatalf("protected %d sockets, want UDP + TCP", g.calls.Load())
	}
}

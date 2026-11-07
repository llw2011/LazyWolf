package engine

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestTCPKeepAliveConfiguration(t *testing.T) {
	for _, duration := range []time.Duration{-1, 0, 250 * time.Millisecond, 30 * time.Second} {
		t.Run(duration.String(), func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
			})
			defer s.Close()
			var wq waiter.Queue
			ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
			if err != nil {
				t.Fatal(err)
			}
			defer ep.Close()
			e := &Engine{cfg: Config{TCPKeepAlive: duration}}
			e.setTCPKeepAlive(ep)
			if got := ep.SocketOptions().GetKeepAlive(); got != (duration > 0) {
				t.Fatalf("keepalive enabled = %v for %s", got, duration)
			}
			if duration > 0 {
				var idle tcpip.KeepaliveIdleOption
				var interval tcpip.KeepaliveIntervalOption
				if err := ep.GetSockOpt(&idle); err != nil {
					t.Fatal(err)
				}
				if err := ep.GetSockOpt(&interval); err != nil {
					t.Fatal(err)
				}
				if time.Duration(idle) != duration || time.Duration(interval) != duration {
					t.Fatalf("keepalive idle/interval = %s/%s, want %s", time.Duration(idle), time.Duration(interval), duration)
				}
			}
		})
	}
}

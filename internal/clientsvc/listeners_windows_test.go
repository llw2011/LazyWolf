//go:build windows

package clientsvc

import (
	"net"
	"os"
	"testing"

	"lazywolf/internal/desktop"
)

func TestOwnedListenersLoopback(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	pid := uint32(os.Getpid())
	rows := []desktop.Service{
		{Protocol: "tcp", LocalAddress: tcp.Addr().String()},
		{Protocol: "udp", LocalAddress: udp.LocalAddr().String()},
	}
	if !ownedListeners(pid, rows) {
		t.Fatal("failed to identify active TCP and UDP listeners")
	}
	if ownedListeners(0, rows) || ownedListeners(pid+1, rows) ||
		ownedListeners(pid, []desktop.Service{rows[0], rows[0]}) {
		t.Fatal("accepted missing or wrong owner, or duplicate binding")
	}
	for _, addr := range []string{"127.0.0.1:0", "127.0.0.1:03389", "127.0.0.2:3389", "localhost:3389", "[::1]:3389", "0.0.0.0:3389"} {
		if ownedListeners(pid, []desktop.Service{{Protocol: "tcp", LocalAddress: addr}}) {
			t.Fatal("accepted invalid bind address")
		}
	}
}

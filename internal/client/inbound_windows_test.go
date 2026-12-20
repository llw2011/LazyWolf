//go:build windows

package client

import (
	"errors"
	"net"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"

	"lazywolf/internal/portowner"
)

func TestInboundOnlyOverridesRDP(t *testing.T) {
	for _, port := range inboundBridgePorts {
		if port == rdpTunnelPort {
			continue
		}
		if local, verify := inboundTarget(port); local != port || verify != nil {
			t.Fatalf("unexpected override for port %d", port)
		}
	}
	if local, verify := rdpTarget(rdpTunnelPort, nil, nil); local != 3389 || verify != nil {
		t.Fatal("standard RDP must work without service query privileges")
	}
}

func TestInboundPortNumber(t *testing.T) {
	for _, tc := range []struct {
		value uint64
		kind  uint32
		err   error
		want  uint16
	}{
		{3389, registry.DWORD, nil, 3389},
		{44551, registry.DWORD, nil, 44551},
		{65535, registry.DWORD, nil, 65535},
		{65536, registry.DWORD, nil, 3389},
		{0, registry.DWORD, nil, 3389},
		{22, registry.QWORD, nil, 3389},
		{443, registry.DWORD, errors.New("unavailable"), 3389},
	} {
		if got := rdpPortNumber(tc.value, tc.kind, tc.err); got != tc.want {
			t.Fatalf("port=%d kind=%d got %d, want %d", tc.value, tc.kind, got, tc.want)
		}
	}
}

func TestInboundCustomRDPChecksOwnerBeforeAndAfterDial(t *testing.T) {
	// Use a private test process listener instead of any live Windows service.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	pid := uint32(os.Getpid())
	running := func() uint32 { return pid }
	local, verify := rdpTarget(port, running, portowner.OwnsLocalTCP)
	if local != port || verify == nil || !verify() {
		t.Fatal("failed to verify legitimate local listener")
	}
	pid++
	if verify() {
		t.Fatal("accepted service restart during dial")
	}
	if local, _ := rdpTarget(port, running, portowner.OwnsLocalTCP); local != 0 {
		t.Fatal("unexpected owner forwarded to another local listener")
	}
	pid--
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if verify() {
		t.Fatal("accepted listener disappearing during dial")
	}
	if local, _ := rdpTarget(port, func() uint32 { return 0 }, nil); local != 0 {
		t.Fatal("unavailable service incorrectly fell back to a local listener")
	}
}

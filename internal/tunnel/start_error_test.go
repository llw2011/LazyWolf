package tunnel

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

func TestTransientUDPListenErrorClassification(t *testing.T) {
	std := conn.NewStdNetBind()
	operation := func(network string, err error) error {
		return &net.OpError{Op: "listen", Net: network, Err: &os.SyscallError{Syscall: "bind", Err: err}}
	}
	for _, tc := range []struct {
		name string
		bind conn.Bind
		err  error
		want bool
	}{
		{"network down", std, operation("udp4", syscall.ENETDOWN), true},
		{"network unreachable", std, operation("udp6", syscall.ENETUNREACH), true},
		{"host unreachable", std, fmt.Errorf("wrapped: %w", operation("udp4", syscall.EHOSTUNREACH)), true},
		{"permission denied", std, operation("udp4", syscall.EACCES), false},
		{"address unavailable", std, operation("udp4", syscall.EADDRNOTAVAIL), true},
		{"address unavailable v6 wrapped", std, fmt.Errorf("wrapped: %w", operation("udp6", syscall.EADDRNOTAVAIL)), true},
		{"address unavailable without listen wrapper", std, syscall.EADDRNOTAVAIL, false},
		{"address unavailable custom bind", loopbackBind(), operation("udp4", syscall.EADDRNOTAVAIL), false},
		{"ports exhausted", std, operation("udp4", syscall.EADDRINUSE), false},
		{"route error without listen wrapper", std, syscall.ENETDOWN, false},
		{"non UDP listen", std, operation("tcp", syscall.ENETDOWN), false},
		{"UDP write", std, &net.OpError{Op: "write", Net: "udp4", Err: syscall.ENETDOWN}, false},
		{"custom bind", loopbackBind(), operation("udp4", syscall.ENETDOWN), false},
		{"opaque error", std, errors.New("network down"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransientUDPListenError(tc.bind, tc.err); got != tc.want {
				t.Fatalf("classification = %v; want %v", got, tc.want)
			}
		})
	}
}

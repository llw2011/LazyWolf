//go:build !linux

package lwmobile

import (
	"errors"

	"golang.zx2c4.com/wireguard/tun"
)

// openTUN: a TUN file descriptor only exists on Android (and Linux).
// Other hosts build the package for unit tests, which inject their own.
func openTUN(int) (tun.Device, error) {
	return nil, errors.New("a TUN file descriptor needs Android or Linux")
}

func closeFD(int) {}

func packetDescriptor(int) (bool, error) {
	return false, errors.New("a packet fd needs Android or Linux")
}
func openPacketTUN(int, int) (tun.Device, error) {
	return nil, errors.New("a packet fd needs Android or Linux")
}

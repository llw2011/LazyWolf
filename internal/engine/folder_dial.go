package engine

import (
	"context"
	"errors"
	"fmt"
	"net"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"lazywolf/internal/folderhelper"
)

// ErrFolderDial is returned when the server cannot reach a device helper
// through the existing tunnel.
var ErrFolderDial = errors.New("folder helper unreachable")

// DialFolderHelper opens a TCP connection through the WireGuard stack to
// the device-side folder helper. It only dials an active device at the
// helper port: this is not a general TCP/SSH forwarder.
func (e *Engine) DialFolderHelper(ctx context.Context, deviceID string) (net.Conn, error) {
	if e == nil || e.stack == nil {
		return nil, fmt.Errorf("%w: engine is not running", ErrFolderDial)
	}
	s := e.snap.Load()
	if s == nil {
		return nil, fmt.Errorf("%w: no snapshot", ErrFolderDial)
	}
	dev := s.byID[deviceID]
	if dev == nil || !dev.ip.IsValid() {
		return nil, fmt.Errorf("%w: device is not connected", ErrFolderDial)
	}
	if ctx == nil {
		ctx = e.ctx
	}
	c, err := gonet.DialContextTCP(ctx, e.stack, tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4(dev.ip.As4()),
		Port: folderhelper.Port,
	}, ipv4.ProtocolNumber)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFolderDial, err)
	}
	return c, nil
}

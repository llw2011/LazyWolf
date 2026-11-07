package lwmobile

import (
	"io"

	"golang.zx2c4.com/wireguard/tun"
)

// packetWriteTUN normalizes the pinned Linux NativeTun.Write implementation:
// it returns a byte count, despite tun.Device specifying a packet count. The
// Android VpnService fd is a non-offload TUN (BatchSize=1, checked in openTUN).
// Issue one native write per packet so errors/short writes never make a later
// packet look successful, and expose only the completed prefix to the core.
type packetWriteTUN struct{ tun.Device }

func (t *packetWriteTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, packet := range bufs {
		if offset < 0 || offset > len(packet) {
			return i, io.ErrShortBuffer
		}
		n, err := t.Device.Write(bufs[i:i+1], offset)
		if err != nil {
			return i, err
		}
		if n != len(packet)-offset {
			return i, io.ErrShortWrite
		}
	}
	return len(bufs), nil
}

//go:build linux

package lwmobile

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// openTUN wraps the VpnService fd with wireguard-go's public
// CreateUnmonitoredTUNFromFD (GOOS=android uses its linux code). It owns
// fd from the call on: if the fd cannot even be made non-blocking it is
// closed here; after that wireguard-go has wrapped it in an *os.File, so
// on a later error that file's finalizer closes it (closing it here too
// could close a reused fd number).
func openTUN(fd int) (tun.Device, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("TUN fd: %v", err)
	}
	dev, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		// Side effect: the fd now sits in an *os.File nobody holds, so
		// it (and with it the VpnService interface, which Android tears
		// down only when the last fd is closed) is released when the
		// garbage collector runs that file's finalizer, not now. Ask for
		// a collection so the VPN key icon does not linger; this is an
		// error path only (a bad fd from the app), never the normal one.
		runtime.GC()
		return nil, fmt.Errorf("TUN fd: %v", err)
	}
	// The pinned NativeTun.Write returns bytes, unlike the interface's packet
	// count. Android's plain VpnService fd has no virtio/GSO header and uses a
	// one-packet batch; do not silently count a future offload device as plain IP.
	if dev.BatchSize() != 1 {
		dev.Close()
		return nil, fmt.Errorf("TUN fd: offload batching is unsupported")
	}
	return &packetWriteTUN{Device: dev}, nil
}

func closeFD(fd int) { unix.Close(fd) }

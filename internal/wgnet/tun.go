//go:build !android

package wgnet

import (
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// NetTun is the tun.Device wireguard-go reads from and writes to: a gVisor
// channel link endpoint. Decrypted packets from peers are injected into
// the netstack; packets the netstack emits are handed to wireguard-go.
// Unlike wireguard-go's tun/netstack it closes through a done channel, so
// a late WriteNotify can never send on a closed channel.
type NetTun struct {
	ep       *channel.Endpoint
	events   chan tun.Event
	incoming chan *buffer.View
	mtu      int
	// Accept, if set, filters decrypted packets by destination and IP
	// protocol before they are injected (set before the device starts).
	Accept func(dst netip.Addr, proto uint8) bool
	// HubForward, if set, may consume a decrypted packet (for example to
	// re-queue it toward another peer). Return true if the packet was taken.
	// Checked before Accept. Set before the device starts.
	HubForward func(dst netip.Addr, packet []byte) bool

	done      chan struct{}
	closeOnce sync.Once
}

var _ tun.Device = (*NetTun)(nil)

func NewNetTun(mtu int) *NetTun {
	t := &NetTun{
		ep:       channel.New(1024, uint32(mtu), ""),
		events:   make(chan tun.Event, 1),
		incoming: make(chan *buffer.View),
		mtu:      mtu,
		done:     make(chan struct{}),
	}
	t.ep.AddNotify(t)
	t.events <- tun.EventUp
	return t
}

// LinkEndpoint is the gVisor link endpoint to create the netstack NIC on.
func (t *NetTun) LinkEndpoint() *channel.Endpoint { return t.ep }

func (t *NetTun) File() *os.File           { return nil }
func (t *NetTun) Name() (string, error)    { return "lazywolf", nil }
func (t *NetTun) MTU() (int, error)        { return t.mtu, nil }
func (t *NetTun) Events() <-chan tun.Event { return t.events }
func (t *NetTun) BatchSize() int           { return 1 }

// Read returns the next packet emitted by the netstack.
func (t *NetTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case v := <-t.incoming:
		n, err := v.Read(bufs[0][offset:])
		v.Release()
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	case <-t.done:
		return 0, os.ErrClosed
	}
}

// Write injects decrypted IPv4 packets into the netstack; anything else
// is dropped (the tunnel is IPv4 only).
func (t *NetTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := b[offset:]
		if len(p) < header.IPv4MinimumSize || p[0]>>4 != 4 {
			continue
		}
		dst := netip.AddrFrom4([4]byte(p[16:20]))
		if t.HubForward != nil && t.HubForward(dst, p) {
			continue
		}
		if t.Accept != nil && !t.Accept(dst, p[9]) {
			continue
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		t.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		pkb.DecRef()
	}
	return len(bufs), nil
}

// WriteNotify implements channel.Notification: the netstack queued an
// outbound packet.
func (t *NetTun) WriteNotify() {
	pkt := t.ep.Read()
	if pkt == nil {
		return
	}
	v := pkt.ToView()
	pkt.DecRef()
	select {
	case t.incoming <- v:
	case <-t.done:
		v.Release()
	}
}

// PushToWireGuard hands an IPv4 packet to wireguard-go for encryption and
// send, the same path netstack outbound packets use. The packet is copied.
func (t *NetTun) PushToWireGuard(p []byte) bool {
	if t == nil || len(p) < header.IPv4MinimumSize {
		return false
	}
	cp := append([]byte(nil), p...)
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(cp)})
	v := pkb.ToView()
	pkb.DecRef()
	select {
	case t.incoming <- v:
		return true
	case <-t.done:
		v.Release()
		return false
	}
}

func (t *NetTun) Close() error {
	t.closeOnce.Do(func() {
		close(t.done)
		t.ep.Close()
	})
	return nil
}

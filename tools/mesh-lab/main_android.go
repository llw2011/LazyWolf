//go:build meshlab && android

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/wgnet"
	"lazywolf/mobile/lwmobile"
)

// One OS socket per network. The USB hub leg is always loopback. Only the
// private LAN leg can lose packets, and only inside this diagnostic process.
type phoneBind struct {
	lan, usb                 wgnet.UDPBind
	pc, adapter              netip.AddrPort
	old                      uint16
	mapAddr                  netip.Addr
	sharedHub                *leg
	oldOuter                 uint16
	mapping                  atomic.Pointer[portMap]
	block                    atomic.Bool
	oneWay                   bool
	dropped                  atomic.Uint64
	sent, received, rejected atomic.Uint64
}

func (b *phoneBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, p, err := b.lan.Open(port)
	if err != nil {
		return nil, 0, err
	}
	if p == b.old {
		b.lan.Close()
		return nil, 0, errors.New("did not rotate LAN port")
	}
	hub, _, err := b.usb.Open(0)
	if err != nil {
		b.lan.Close()
		return nil, 0, err
	}
	source := b.pc
	if b.mapAddr.IsValid() {
		m, err := newPortMap(b.mapAddr, b.pc, p, b.old, b.oldOuter, b.sharedHub, b.usb.BoundPort())
		if err != nil {
			b.lan.Close()
			b.usb.Close()
			return nil, 0, err
		}
		b.mapping.Store(m)
		source = m.loopback
	}
	filter := func(read conn.ReceiveFunc, want netip.AddrPort, direct bool) conn.ReceiveFunc {
		return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			for {
				n, err := read(bufs, sizes, eps)
				if err != nil || n == 0 {
					return n, err
				}
				if eps[0].DstToString() != want.String() {
					if direct {
						b.rejected.Add(1)
					}
					continue
				}
				if direct {
					b.received.Add(1)
				}
				if direct && !b.oneWay && b.block.Load() {
					b.dropped.Add(uint64(n))
					continue
				}
				if direct && b.mapAddr.IsValid() || !direct && b.sharedHub != nil {
					target := b.pc
					if !direct {
						target = b.adapter
					}
					eps[0], err = b.lan.ParseEndpoint(target.String())
					if err != nil {
						return 0, err
					}
				}
				return n, nil
			}
		}
	}
	hubSource := b.adapter
	if b.sharedHub != nil {
		hubSource = b.mapping.Load().hub.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	return []conn.ReceiveFunc{filter(fns[0], source, true), filter(hub[0], hubSource, false)}, p, nil
}

func (b *phoneBind) Close() error {
	if m := b.mapping.Swap(nil); m != nil {
		m.close()
	}
	return errors.Join(b.lan.Close(), b.usb.Close())
}
func (*phoneBind) BatchSize() int                                  { return 1 }
func (*phoneBind) SetMark(uint32) error                            { return nil }
func (b *phoneBind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.lan.ParseEndpoint(s) }
func (b *phoneBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	switch ep.DstToString() {
	case b.adapter.String():
		if b.sharedHub != nil {
			m := b.mapping.Load()
			if m == nil {
				return net.ErrClosed
			}
			mapped, err := b.usb.ParseEndpoint(m.hub.LocalAddr().String())
			if err != nil {
				return err
			}
			ep = mapped
		}
		return b.usb.Send(bufs, ep)
	case b.pc.String():
		if b.block.Load() {
			b.dropped.Add(uint64(len(bufs)))
			return nil
		}
		if b.mapAddr.IsValid() {
			m := b.mapping.Load()
			if m == nil {
				return net.ErrClosed
			}
			mapped, err := b.lan.ParseEndpoint(m.loopback.String())
			if err != nil {
				return err
			}
			ep = mapped
		}
		err := b.lan.Send(bufs, ep)
		if err == nil {
			b.sent.Add(uint64(len(bufs)))
		}
		return err
	default:
		return conn.ErrWrongEndpointType
	}
}

// Echo only fixed-size IPv4 UDP challenges from the private lab tunnel.
// Swapping the IP addresses and ports preserves both one's-complement sums.
func echo(ctx context.Context, memory *tuntest.ChannelTUN) {
	be := binary.BigEndian
	for {
		select {
		case <-ctx.Done():
			return
		case p, ok := <-memory.Inbound:
			if !ok {
				return
			}
			if len(p) != echoSize+28 || p[0] != 0x45 || p[9] != 17 ||
				int(be.Uint16(p[2:])) != len(p) || be.Uint16(p[6:])&0x3fff != 0 ||
				[4]byte(p[12:]) != netip.MustParseAddr(desktopIP).As4() || [4]byte(p[16:]) != netip.MustParseAddr(mobileIP).As4() ||
				be.Uint16(p[22:]) != echoPort || be.Uint16(p[24:]) != echoSize+8 || !bytes.HasPrefix(p[28:], []byte(marker)) {
				continue
			}
			for i := 12; i < 16; i++ {
				p[i], p[i+4] = p[i+4], p[i]
			}
			for i := 20; i < 22; i++ {
				p[i], p[i+2] = p[i+2], p[i]
			}
			select {
			case memory.Outbound <- p:
			case <-ctx.Done():
				return
			}
		}
	}
}

func run(o *options) error {
	private, err := keys.NewPrivateKey()
	if err != nil {
		return err
	}
	defer private.Zero()
	pub, err := private.PublicKey()
	if err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(loop, 0))}
	c, err := dialer.Dial("tcp4", o.usb.String())
	if err != nil {
		return err
	}
	l, err := openLink(c, o.usbOnly)
	if err != nil {
		return err
	}
	defer l.close()
	if err := l.prove(o, hello, "phone", pub[:]); err != nil {
		return err
	}
	cfg, err := l.verify(o, setup, "host", 66)
	if err != nil {
		return err
	}
	server, desktop := keys.PublicKey(cfg[:32]), keys.PublicKey(cfg[32:64])
	pc := netip.AddrPortFrom(o.pc, binary.BigEndian.Uint16(cfg[64:]))
	if pc.Port() < 1024 || desktop.IsZero() || server.IsZero() {
		return errUSB
	}
	adapter := l.hub.addr()
	if o.usbOnly {
		if o.discover {
			// This source exists only on the simulated data plane. The desktop
			// does not receive its value in the control exchange.
			var octets [2]byte
			rand.Read(octets[:])
			l.peer.discovery = &usbDiscovery{local: netip.AddrFrom4([4]byte{10, 253, octets[0], 1 + octets[1]%254})}
			note("USB simulated external address=%s", l.peer.discovery.local)
		} else {
			l.peer.remote.Store(uint32(pc.Port()))
		}
	}
	if o.observed {
		l.hub.localSource = o.phone
	}
	l.bridge(0)
	var lab *lwmobile.LabSession
	var cancel context.CancelFunc
	var b *phoneBind
	var oldOuter uint16
	stop := func() {
		if lab != nil {
			l.hub.target.Store(0)
			if l.peer != nil {
				l.peer.target.Store(0)
			}
			cancel()
			if m := b.mapping.Load(); m != nil {
				oldOuter = m.port
			}
			lab.Close()
			note("direct socket sent=%d received=%d unrelated=%d", b.sent.Load(), b.received.Load(), b.rejected.Load())
			lab = nil
		}
	}
	defer stop()
	restart := func(old uint16) error {
		stop()
		b = &phoneBind{pc: pc, adapter: adapter, old: old, oneWay: o.oneWay}
		b.lan.Addr, b.usb.Addr = o.phone, loop
		var bind conn.Bind = b
		if o.usbOnly {
			b.lan.Addr = loop
			b.pc = l.peer.addr()
			bind = &loopBind{Bind: b, hub: adapter, peer: l.peer, virtual: o.pc}
		}
		if o.remap {
			// The mobile engine sees only the inside port on loopback. The
			// connected mapping owns the separate LAN/USB source socket.
			b.mapAddr, b.oldOuter = b.lan.Addr, oldOuter
			b.lan.Addr = loop
		}
		if o.observed {
			b.sharedHub = l.hub
		}
		// Publish the loopback source before WireGuard sends its first packet.
		b.usb.ListenUDP = func(network string, addr *net.UDPAddr) (*net.UDPConn, error) {
			conn, err := net.ListenUDP(network, addr)
			if err == nil && !o.observed {
				l.hub.target.Store(uint32(conn.LocalAddr().(*net.UDPAddr).Port))
			}
			return conn, err
		}
		memory := tuntest.NewChannelTUN()
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		go echo(ctx, memory)
		lab, err = lwmobile.StartLabSession(o.phone, adapter, server, private, o.psk(), bind, memory.TUN(), routeLog)
		if err != nil {
			cancel()
			return err
		}
		port := b.lan.BoundPort()
		if port == 0 || port == old {
			return errors.New("invalid phone port")
		}
		wirePort := port
		if m := b.mapping.Load(); m != nil {
			wirePort = m.port
			note("UDP remap inside=%d outside=%d", port, wirePort)
		}
		if o.usbOnly && o.discover {
			l.peer.target.Store(uint32(wirePort))
			l.peer.discovery.state.Store(&usbGeneration{inside: port, remote: pc})
		}
		note("phone UDP=%d hub socket=%d", port, b.usb.BoundPort())
		return l.send(ready, binary.BigEndian.AppendUint16(nil, port))
	}
	if err := restart(0); err != nil {
		return err
	}
	for _, expected := range []byte{punch, drop, restore, rotate, punch, finish} {
		select {
		case <-l.done:
			return errUSB
		case cmd := <-l.commands:
			if cmd.kind != expected || len(cmd.data) != 0 {
				return errUSB
			}
		}
		switch expected {
		case punch:
			err = lab.SetPeer(devicecatalog.Peer{ID: "dev_0000000000000002", Name: "pc", PublicKey: desktop.String(), TunnelIP: desktopIP, Endpoints: []string{pc.String()}})
		case drop:
			b.block.Store(true)
			note("dropping direct UDP")
			err = l.send(drop, nil)
		case restore:
			b.block.Store(false)
			note("direct UDP restored, dropped=%d", b.dropped.Load())
			err = l.send(restore, binary.BigEndian.AppendUint64(nil, b.dropped.Load()))
		case rotate:
			err = restart(b.lan.BoundPort())
		case finish:
			stop()
			return l.send(finish, nil)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

//go:build meshlab && (windows || android)

// A bounded two-device lab. USB carries control and encrypted hub datagrams.
// Direct UDP uses real LAN sockets unless -usb-only isolates both paths.
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lazywolf/internal/keys"
)

const (
	desktopIP = "10.66.66.2"
	mobileIP  = "10.66.66.3"
	echoPort  = 34191
	echoSize  = 896
	marker    = "LW-MESH-ECHO-1"
	limit     = 150 * time.Second
)

var (
	loop   = netip.MustParseAddr("127.0.0.1")
	start  = time.Now()
	errUSB = errors.New("USB channel closed or invalid")
)

type options struct {
	pc, phone, nat netip.Addr
	usb            netip.AddrPort
	any            bool
	usbOnly        bool
	purpose        bool
	window         bool
	oneWay         bool
	discover       bool
	observed       bool
	remap          bool
	key            [32]byte
}

func note(format string, args ...any) {
	fmt.Printf("%6.2fs %s\n", time.Since(start).Seconds(), fmt.Sprintf(format, args...))
}

func main() {
	if code, handled := windowEntry(os.Args[1:]); handled {
		os.Exit(code)
	}
	time.AfterFunc(limit, func() { note("timeout"); os.Exit(2) })
	var o options
	flag.TextVar(&o.pc, "pc", netip.Addr{}, "PC private IPv4")
	flag.TextVar(&o.phone, "phone", netip.Addr{}, "phone private IPv4")
	flag.TextVar(&o.nat, "nat", netip.Addr{}, "translated phone IPv4")
	flag.BoolVar(&o.any, "any", false, "use OS source selection for desktop UDP")
	flag.BoolVar(&o.usbOnly, "usb-only", false, "isolate both paths on loopback and USB")
	flag.BoolVar(&o.purpose, "purpose", false, "exercise the mobile purpose API on an isolated USB console")
	flag.BoolVar(&o.window, "window", false, "exercise one synthetic browser surface in the isolated purpose lab")
	flag.BoolVar(&o.oneWay, "one-way", false, "drop only the mobile-to-desktop leg after a stable handshake")
	flag.BoolVar(&o.discover, "discover", false, "advertise only the phone's inside address, never provide -nat")
	flag.BoolVar(&o.observed, "observed", false, "LAN lab: share the phone's random mapping with the isolated hub leg")
	flag.BoolVar(&o.remap, "remap", false, "use an independent phone UDP port for each discovery round")
	port := flag.Uint("usb", 0, "ADB reverse TCP port on loopback")
	flag.Parse()
	if o.purpose || o.window {
		valid := o.usbOnly && o.purpose
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "purpose" && f.Name != "window" && f.Name != "usb-only" && f.Name != "usb" {
				valid = false
			}
		})
		if !valid {
			note("expected -purpose -usb-only -usb <port> with optional -window")
			os.Exit(2)
		}
	}
	var suppliedNAT bool
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "nat" {
			suppliedNAT = true
		}
	})
	if o.discover && suppliedNAT || o.remap && !o.discover || o.observed && (!o.remap || o.usbOnly) {
		note("-discover excludes -nat and is required by -remap; -observed needs LAN -remap")
		os.Exit(2)
	}
	if o.usbOnly {
		// PortHint requires RFC1918 addresses. These are catalog labels only:
		// the transport maps them to the private loopback adapter before Send.
		o.pc = netip.MustParseAddr("10.254.0.2")
		o.phone = netip.MustParseAddr("10.254.1.3")
		if !o.discover {
			o.nat = netip.MustParseAddr("10.254.0.3")
		}
		o.any = false
	}
	addrs := []netip.Addr{o.pc, o.phone}
	if !o.discover {
		addrs = append(addrs, o.nat)
	}
	for _, a := range addrs {
		if !a.Is4() || !a.IsPrivate() || *port < 1024 || *port > 65535 || flag.NArg() != 0 || o.pc == o.phone || o.pc == o.nat {
			note("invalid lab addresses or port")
			os.Exit(2)
		}
	}
	o.usb = netip.AddrPortFrom(loop, uint16(*port))
	line, _, err := bufio.NewReader(io.LimitReader(os.Stdin, 67)).ReadLine()
	if err != nil || len(line) != 64 {
		note("missing one-time input")
		os.Exit(2)
	}
	_, err = hex.Decode(o.key[:], line)
	clear(line)
	if err != nil || o.key == [32]byte{} {
		note("invalid one-time input")
		os.Exit(2)
	}
	if o.purpose {
		err = runPurpose(&o)
	} else {
		err = run(&o)
	}
	clear(o.key[:])
	if err != nil {
		note("failed: %v", err)
		os.Exit(1)
	}
	note("complete")
}

// Only ephemeral public keys and proofs cross USB. Each side derives the
// temporary hub PSK from the independently supplied one-time challenge.
func (o *options) mac(label string, data []byte) []byte {
	h := hmac.New(sha256.New, o.key[:])
	if o.window {
		h.Write([]byte("window-lab-v1|"))
	}
	if o.usbOnly {
		h.Write([]byte("usb-only|"))
	}
	if o.discover {
		h.Write([]byte("discover|"))
		if o.remap {
			h.Write([]byte("remap|"))
		}
		if o.observed {
			h.Write([]byte("shared-source|"))
		}
	}
	fmt.Fprintf(h, "LW1|%s|%s|%s|%s|", label, o.pc, o.phone, o.nat)
	h.Write(data)
	return h.Sum(nil)
}

func (o *options) psk() keys.PresharedKey {
	return keys.PresharedKey(o.mac("phone-psk", nil))
}

func routeLog(format string, args ...any) {
	switch {
	case strings.Contains(format, "direct UDP via") && len(args) > 0:
		if ap, ok := args[len(args)-1].(netip.AddrPort); ok {
			note("route=direct peer=%s", ap)
		}
	case strings.Contains(format, "mesh peer") && strings.Contains(format, "via hub"):
		note("route=hub")
	case strings.Contains(format, "(hole punch)"):
		note("direct probe")
	}
}

const (
	datagram byte = iota
	hello
	setup
	ready
	punch
	drop
	restore
	rotate
	finish
	peerDatagram
)

type frame struct {
	kind byte
	data []byte
}

// One USB session. Each path has its own loopback socket and frame type.
type link struct {
	net.Conn
	mu       sync.Mutex
	hub      *leg
	peer     *leg
	commands chan frame
	done     chan struct{}
	once     sync.Once
}

type leg struct {
	udp            *net.UDPConn
	kind           byte
	target, remote atomic.Uint32
	tx, rx         atomic.Uint64
	discovery      *usbDiscovery
	// The shared-mapping lab preserves UDP source metadata on the hub
	// datagrams, never in an invitation or in the ready/rotate messages.
	localSource   netip.Addr
	observeSource netip.Addr
	lastSource    atomic.Pointer[netip.AddrPort]
}

func (p *leg) addr() netip.AddrPort { return p.udp.LocalAddr().(*net.UDPAddr).AddrPort() }

func newLeg(kind byte) (*leg, error) {
	u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
	if err != nil {
		return nil, err
	}
	return &leg{udp: u, kind: kind}, nil
}

func openLink(c net.Conn, usbOnly bool) (*link, error) {
	c.SetDeadline(start.Add(limit))
	hub, err := newLeg(datagram)
	if err != nil {
		c.Close()
		return nil, err
	}
	l := &link{Conn: c, hub: hub, commands: make(chan frame, 4), done: make(chan struct{})}
	if usbOnly {
		l.peer, err = newLeg(peerDatagram)
		if err != nil {
			l.close()
			return nil, err
		}
		note("USB only, loopback adapters hub=%d peer=%d", hub.addr().Port(), l.peer.addr().Port())
	}
	return l, nil
}

func (l *link) close() {
	l.once.Do(func() {
		close(l.done)
		l.Conn.Close()
		l.hub.udp.Close()
		if l.peer != nil {
			l.peer.udp.Close()
		}
	})
}

func (l *link) send(kind byte, data []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	buf := make([]byte, 3+len(data))
	buf[0] = kind
	binary.BigEndian.PutUint16(buf[1:], uint16(len(data)))
	copy(buf[3:], data)
	l.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := l.Write(buf); err != nil {
		l.close()
		return errUSB
	}
	return nil
}

func (l *link) receive() (frame, error) {
	var h [3]byte
	if _, err := io.ReadFull(l, h[:]); err != nil || binary.BigEndian.Uint16(h[1:]) > 2048 {
		return frame{}, errUSB
	}
	f := frame{h[0], make([]byte, binary.BigEndian.Uint16(h[1:]))}
	if _, err := io.ReadFull(l, f.data); err != nil {
		return frame{}, errUSB
	}
	return f, nil
}

func (l *link) prove(o *options, kind byte, label string, data []byte) error {
	return l.send(kind, append(data, o.mac(label, data)...))
}

func (l *link) verify(o *options, kind byte, label string, size int) ([]byte, error) {
	l.SetReadDeadline(time.Now().Add(8 * time.Second))
	f, err := l.receive()
	l.SetReadDeadline(start.Add(limit))
	if err != nil || f.kind != kind || len(f.data) != size+sha256.Size || !hmac.Equal(f.data[size:], o.mac(label, f.data[:size])) {
		return nil, errUSB
	}
	return f.data[:size], nil
}

func (l *link) pump(p *leg) {
	defer l.close()
	buf := make([]byte, 2048)
	head := 4
	if p.discovery != nil {
		head = discoveryHeader
	} else if p.localSource.IsValid() {
		head = 6
	}
	for {
		n, src, err := p.udp.ReadFromUDPAddrPort(buf[head:])
		if err != nil {
			return
		}
		if src.Addr() != p.targetAddr() || uint32(src.Port()) != p.target.Load() {
			continue
		}
		data := buf[head : head+n]
		if p.localSource.IsValid() {
			copy(buf[:4], src.Addr().AsSlice())
			binary.BigEndian.PutUint16(buf[4:], src.Port())
			data = buf[:head+n]
		}
		if p.kind == peerDatagram {
			binary.BigEndian.PutUint16(buf, src.Port())
			if p.discovery != nil {
				if !p.discovery.encode(buf) {
					continue
				}
			} else {
				port := uint16(p.remote.Load())
				if port == 0 {
					continue
				}
				binary.BigEndian.PutUint16(buf[2:], port)
			}
			data = buf[:head+n]
		}
		p.tx.Add(uint64(n))
		if l.send(p.kind, data) != nil {
			return
		}
	}
}

func (p *leg) targetAddr() netip.Addr {
	if p.localSource.IsValid() {
		return p.localSource
	}
	return loop
}

func (l *link) bridge(port uint16) {
	l.hub.target.Store(uint32(port))
	go l.pump(l.hub)
	if l.peer != nil {
		go l.pump(l.peer)
	}
	go func() {
		defer l.close()
		for {
			f, err := l.receive()
			if err != nil {
				return
			}
			p := l.hub
			port := uint16(p.target.Load())
			switch f.kind {
			case peerDatagram:
				p = l.peer
				if p == nil || len(f.data) < 4 {
					return
				}
				port = uint16(p.target.Load())
				if binary.BigEndian.Uint16(f.data[2:]) != port || port == 0 {
					continue
				}
				if p.discovery != nil {
					if !p.discovery.accept(f.data) {
						continue
					}
					f.data = f.data[discoveryHeader:]
				} else {
					if uint32(binary.BigEndian.Uint16(f.data)) != p.remote.Load() {
						continue
					}
					f.data = f.data[4:]
				}
			case datagram:
				if p.observeSource.IsValid() {
					if len(f.data) < 6+32 {
						return
					}
					src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(f.data)), binary.BigEndian.Uint16(f.data[4:]))
					if src.Addr() != p.observeSource || src.Port() < 1024 {
						return
					}
					p.lastSource.Store(&src)
					f.data = f.data[6:]
				}
			default:
				select {
				case l.commands <- f:
				default:
					return
				}
				continue
			}
			if port != 0 {
				p.rx.Add(uint64(len(f.data)))
				if _, err := p.udp.WriteToUDPAddrPort(f.data, netip.AddrPortFrom(p.targetAddr(), port)); err != nil {
					return
				}
			}
		}
	}()
}

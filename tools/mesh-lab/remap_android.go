//go:build meshlab && android

package main

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"lazywolf/internal/wgnet"
)

// Only two fixed destinations exist: the desktop and, optionally, the
// local USB hub adapter. No packet can select a forwarding target.
type portMap struct {
	inside, outside *net.UDPConn
	hub             *net.UDPConn
	loopback        netip.AddrPort
	port            uint16
	wg              sync.WaitGroup
	tx, rx          atomic.Uint64
}

func newPortMap(local netip.Addr, desktop netip.AddrPort, inner, previousInner, previousOuter uint16, shared *leg, hubPort uint16) (*portMap, error) {
	relay, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, inner)))
	if err != nil {
		return nil, err
	}
	for range 8 {
		out, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
		if err != nil {
			relay.Close()
			return nil, err
		}
		port := out.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		if port < 1024 || port == inner || port == previousInner || port == previousOuter {
			out.Close()
			continue
		}
		m := &portMap{inside: relay, outside: out, loopback: relay.LocalAddr().(*net.UDPAddr).AddrPort(), port: port}
		var adapter netip.AddrPort
		if shared != nil {
			m.hub, err = net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)),
				net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, hubPort)))
			if err != nil {
				out.Close()
				relay.Close()
				return nil, err
			}
			adapter = shared.addr()
			shared.target.Store(uint32(port))
			m.wg.Add(1)
			go m.send(m.hub, adapter, nil)
		}
		m.wg.Add(2)
		go m.send(relay, desktop, &m.tx)
		go m.receive(desktop, adapter)
		return m, nil
	}
	relay.Close()
	return nil, errors.New("distinct ephemeral UDP mapping unavailable")
}

func wgFrame(p []byte) bool {
	return len(p) >= 32 && len(p) <= 2048 && p[0] >= 1 && p[0] <= 4 && p[1] == 0 && p[2] == 0 && p[3] == 0
}

func (m *portMap) send(in *net.UDPConn, to netip.AddrPort, count *atomic.Uint64) {
	defer m.wg.Done()
	var buf [2049]byte
	for {
		n, err := in.Read(buf[:])
		if err != nil {
			if wgnet.TransientUDPError(err) {
				continue
			}
			return
		}
		// Only WireGuard-sized frames can cross this single-session mapping.
		if !wgFrame(buf[:n]) {
			continue
		}
		if _, err := m.outside.WriteToUDPAddrPort(buf[:n], to); err != nil {
			if wgnet.TransientUDPError(err) {
				continue
			}
			return
		}
		if count != nil {
			count.Add(1)
		}
	}
}

func (m *portMap) receive(desktop, adapter netip.AddrPort) {
	defer m.wg.Done()
	var buf [2049]byte
	for {
		n, src, err := m.outside.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			if wgnet.TransientUDPError(err) {
				continue
			}
			return
		}
		if !wgFrame(buf[:n]) {
			continue
		}
		switch src {
		case desktop:
			if _, err := m.inside.Write(buf[:n]); err == nil {
				m.rx.Add(1)
			}
		case adapter:
			if m.hub != nil {
				_, _ = m.hub.Write(buf[:n])
			}
		}
	}
}

func (m *portMap) close() {
	m.inside.Close()
	m.outside.Close()
	if m.hub != nil {
		m.hub.Close()
	}
	m.wg.Wait()
	note("port map closed, sent=%d received=%d", m.tx.Load(), m.rx.Load())
}

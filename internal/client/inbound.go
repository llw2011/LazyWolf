package client

import (
	"context"
	"net"
	"strconv"

	"lazywolf/internal/store"
)

var inboundBridgePorts = store.BridgePorts()

// startInboundBridge listens on this device's tunnel IP for well-known
// ports and forwards each accepted connection to the host loopback. Windows
// Remote Desktop may use a different port locally than its tunnel port.
func (t *Tunnel) startInboundBridge(resolve func(uint16) (uint16, func() bool)) {
	if t == nil || t.stack == nil {
		return
	}
	for _, port := range inboundBridgePorts {
		ln, err := t.ListenTunnelTCP(port)
		if err != nil {
			t.opt.logf("client: inbound bridge :%d: %v", port, err)
			continue
		}
		t.inboundLns = append(t.inboundLns, ln)
		t.wg.Add(1)
		go t.serveInboundBridge(ln, port, resolve)
	}
}

func (t *Tunnel) serveInboundBridge(ln net.Listener, port uint16, resolve func(uint16) (uint16, func() bool)) {
	defer t.wg.Done()
	defer ln.Close()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		lease, ok := t.access.admit(c.RemoteAddr(), port)
		if !ok {
			_ = c.Close()
			continue
		}
		if !t.track(c) {
			c.Close()
			continue
		}
		t.wg.Add(1)
		go func(in net.Conn, grant context.Context) {
			defer t.wg.Done()
			defer t.untrack(in)
			defer in.Close()
			closeIn := context.AfterFunc(grant, func() { _ = in.Close() })
			defer closeIn()
			if grant.Err() != nil {
				return
			}
			local, verify := resolve(port)
			if local == 0 {
				return
			}
			d := net.Dialer{Timeout: t.opt.DialTimeout}
			out, err := d.DialContext(grant, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(local))))
			if err != nil {
				return
			}
			if !t.track(out) {
				out.Close()
				return
			}
			defer t.untrack(out)
			closeOut := context.AfterFunc(grant, func() { _ = out.Close() })
			defer closeOut()
			if grant.Err() != nil || verify != nil && !verify() {
				return
			}
			pipe(in, out, t.opt.HalfCloseTimeout)
		}(c, lease)
	}
}

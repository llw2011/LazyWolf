package engine

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/ports"

	"lazywolf/internal/store"
)

// setConnectPath records the console-selected mode for hub forwarding.
func (e *Engine) setConnectPath(path string) {
	e.connectPath.Store(store.NormConnectPath(path))
}

func (e *Engine) currentConnectPath() string {
	if v := e.connectPath.Load(); v != nil {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return store.ConnectPathDirect
}

// hubRule is directional. WireGuard authenticates the source /32. A
// catalog peer or even a valid handshake conveys no application privilege.
type hubRule struct {
	viewer, provider netip.Addr
	port             uint16
	proto            uint8
}

// Use the same ephemeral range as the client gVisor stack.
var firstClientPort, lastClientPort = ports.NewPortManager().PortRange()

type datagramReturn struct {
	rule       hubRule
	viewerPort uint16
}

type hubPolicy struct {
	rules   map[hubRule]bool
	mu      sync.Mutex
	replies map[datagramReturn]time.Time
}

// Unlike TCP there is no distinction between UDP replies and new requests.
// Only a previously observed, granted datagram can open a short return path.
// State is bounded and is dropped together with its authorization snapshot.
func (h *hubPolicy) udp(fwd, rev hubRule, src, dst uint16) bool {
	if !h.rules[fwd] && !h.rules[rev] {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if h.rules[fwd] {
		if h.replies == nil {
			h.replies = make(map[datagramReturn]time.Time)
		}
		k := datagramReturn{fwd, src}
		if _, known := h.replies[k]; !known && len(h.replies) >= 4096 {
			for key, deadline := range h.replies {
				if !now.Before(deadline) {
					delete(h.replies, key)
				}
			}
			if len(h.replies) >= 4096 {
				return false
			}
		}
		h.replies[k] = now.Add(30 * time.Second)
		return true
	}
	return now.Before(h.replies[datagramReturn{rev, dst}])
}

func (h *hubPolicy) permits(dst netip.Addr, p []byte) bool {
	// Reject options, fragments, truncated or inconsistent lengths before
	// reading ports. No device-to-device forwarding of opaque IP protocols.
	if len(p) < 28 || p[0] != 0x45 || int(binary.BigEndian.Uint16(p[2:])) != len(p) || binary.BigEndian.Uint16(p[6:])&0xbfff != 0 || netip.AddrFrom4([4]byte(p[16:20])) != dst {
		return false
	}
	src := netip.AddrFrom4([4]byte(p[12:16]))
	sport, dport := binary.BigEndian.Uint16(p[20:]), binary.BigEndian.Uint16(p[22:])
	if sport == 0 || dport == 0 || src == dst {
		return false
	}
	fwd, rev := hubRule{src, dst, dport, p[9]}, hubRule{dst, src, sport, p[9]}
	switch p[9] {
	case 6:
		if len(p) < 40 || p[32]>>4 < 5 || 20+int(p[32]>>4)*4 > len(p) {
			return false
		}
		// A live direct stream can return via the hub mid-connection. Only
		// replies to ephemeral ports qualify, never a new SYN or a bridge.
		return h.rules[fwd] || (h.rules[rev] && dport >= firstClientPort && dport <= lastClientPort && !store.IsBridgePort(dport) && p[33]&0x14 != 0 && p[33]&0x06 != 0x06)
	case 17:
		return int(binary.BigEndian.Uint16(p[24:])) == len(p)-20 && h.udp(fwd, rev, sport, dport)
	}
	return false
}

func (e *Engine) hubForward(dst netip.Addr, packet []byte) bool {
	if e == nil || e.tun == nil || e.currentConnectPath() != store.ConnectPathEnhanced {
		return false
	}
	dst = dst.Unmap()
	if !e.cfg.DeviceCIDR.Contains(dst) || dst == e.serverIP {
		return false
	}
	s := e.snap.Load()
	return s != nil && s.hub.permits(dst, packet) && e.tun.PushToWireGuard(packet)
}

package lwmobile

import (
	"encoding/binary"
	"io"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

func (p *profile) serverAddr() netip.Addr {
	// A claim supplies the server's tunnel address as the DNS resolver.
	// Older profiles without DNS use the first host in the device range.
	if len(p.DNS) != 0 && deviceRange.Contains(p.DNS[0]) {
		return p.DNS[0]
	}
	return deviceRange.Addr().Next()
}

// Intersect the profile with Android's supported app network and one DNS
// host. Never widen a narrower service prefix, even for a cached profile
// containing the former enhanced-mode device subnet or a default route.
func (p *profile) viewerRoutes() []netip.Prefix {
	var routes []netip.Prefix
	if dns := p.serverAddr(); dns != p.Address.Addr() {
		if _, ok := p.inAllowed(dns); ok {
			routes = append(routes, netip.PrefixFrom(dns, 32))
		}
	}
	base := len(routes)
	for _, allowed := range p.AllowedIPs {
		if allowed.Contains(serviceRange.Addr()) && allowed.Bits() <= serviceRange.Bits() {
			return append(routes[:base], serviceRange)
		}
		if serviceRange.Contains(allowed.Addr()) {
			routes = append(routes, allowed)
		}
	}
	return routes
}

// The server's /32 is needed for DNS. A legacy server could also dial a
// device port from that address. Reject provider traffic before it reaches
// either the real Android TUN or the packet socket used by app filtering.
// WireGuard authenticates the allowed source ranges. The server proxies
// authorized app responses from their VIP, never from a device IP.
type viewerTUN struct {
	tun.Device
	self, server netip.Addr
}

func (v *viewerTUN) accepts(p []byte) bool {
	if len(p) < 20 || p[0]>>4 != 4 || int(binary.BigEndian.Uint16(p[2:])) != len(p) ||
		netip.AddrFrom4([4]byte(p[16:20])) != v.self {
		return false
	}
	src := netip.AddrFrom4([4]byte(p[12:16]))
	vip := serviceRange.Contains(src)
	if vip && p[9] == 17 {
		// Only the authenticated proxy can originate a service VIP.
		// Preserve large UDP replies, including their IPv4 fragments.
		return true
	}
	// Do not interpret fragments or variable offsets as transport headers.
	if p[0] != 0x45 || binary.BigEndian.Uint16(p[6:])&0xbfff != 0 || len(p) < 28 {
		return false
	}
	if !vip && (src != v.server || binary.BigEndian.Uint16(p[20:]) != 53) {
		return false
	}
	switch p[9] {
	case 6:
		// A viewer never accepts new TCP connections, even from a VIP.
		return len(p) >= 40 && p[32]>>4 >= 5 && 20+int(p[32]>>4)*4 <= len(p) && p[33]&0x14 != 0
	case 17:
		return len(p) >= 40 && int(binary.BigEndian.Uint16(p[24:])) == len(p)-20 && p[30]&0x80 != 0
	}
	return false
}

func (v *viewerTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, packet := range bufs {
		if offset < 0 || offset > len(packet) {
			return i, io.ErrShortBuffer
		}
		if !v.accepts(packet[offset:]) {
			continue // policy drops are consumed, never delivered or counted
		}
		n, err := v.Device.Write(bufs[i:i+1], offset)
		if err != nil {
			return i + n, err
		}
		if n != 1 {
			return i, io.ErrShortWrite
		}
	}
	return len(bufs), nil
}

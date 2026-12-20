package devicecatalog

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

// LocalPunchEndpoints lists punchable IPv4 host:port pairs for this machine's
// active interfaces. Point-to-point (tunnel) and common virtual adapters are
// skipped so a device never advertises its own WireGuard address as a punch target.
func LocalPunchEndpoints(port uint16) []string {
	if port == 0 {
		return nil
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	eps := make([]string, 0, 4)
	seen := map[string]bool{}
	for _, iface := range ifs {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.Contains(name, "hyper-v") || strings.Contains(name, "vethernet") ||
			strings.Contains(name, "vmware") || strings.Contains(name, "virtualbox") ||
			strings.Contains(name, "docker") || strings.Contains(name, "wsl") ||
			strings.Contains(name, "loopback") || strings.Contains(name, "tun") ||
			strings.Contains(name, "wg") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, raw := range addrs {
			n, ok := raw.(*net.IPNet)
			if !ok || n.IP == nil {
				continue
			}
			a, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			a = a.Unmap()
			if !a.Is4() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
				continue
			}
			ap := netip.AddrPortFrom(a, port)
			if !Punchable(ap) {
				continue
			}
			ep := ap.String()
			if seen[ep] {
				continue
			}
			seen[ep] = true
			eps = append(eps, ep)
			if len(eps) >= MaxPunchEndpoints {
				sort.Strings(eps)
				return eps
			}
		}
	}
	sort.Strings(eps)
	return eps
}

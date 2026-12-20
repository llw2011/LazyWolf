//go:build windows

package clientsvc

import (
	"net/netip"

	"lazywolf/internal/client"
	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/portowner"
)

// The status file alone cannot prove a loopback port still belongs to the
// running service. Check each protocol once, without connecting to the port.
func ownedListeners(pid uint32, services []desktop.Service) bool {
	if pid == 0 || len(services) > devicecatalog.MaxServices {
		return false
	}
	var tcp, udp []uint16
	for _, s := range services {
		if client.IsWindowKind(s.Kind) {
			if !s.IsWindow() {
				return false
			}
			continue
		}
		ap, err := netip.ParseAddrPort(s.LocalAddress)
		if err != nil || ap.Addr() != netip.MustParseAddr("127.0.0.1") || ap.Port() == 0 || ap.String() != s.LocalAddress {
			return false
		}
		switch s.Protocol {
		case "tcp":
			tcp = append(tcp, ap.Port())
		case "udp":
			udp = append(udp, ap.Port())
		default:
			return false
		}
	}
	return len(tcp)+len(udp) <= client.MaxForwards && portowner.OwnsLoopback(pid, tcp, udp)
}

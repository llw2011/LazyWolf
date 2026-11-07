package desktop

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strconv"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
)

func serviceKind(proto string, port uint16) string {
	if proto == "udp" {
		return "udp"
	}
	switch port {
	case 22:
		return "ssh"
	case 3389:
		return "rdp"
	case 443, 8443:
		return "https"
	case 80, 8000, 8080, 8081, 3000, 7860, 7861:
		return "http"
	default:
		return "tcp"
	}
}

// Only explicit HTTP launch kinds use application-level origin adaptation.
// HTTPS, SSH, RDP and other TCP/UDP services retain byte-preserving forwarding.
func httpServiceTargets(bindings []serviceBinding) []netip.AddrPort {
	var targets []netip.AddrPort
	seen := make(map[netip.AddrPort]bool)
	for _, binding := range bindings {
		if binding.service.Kind == "http" && binding.service.Protocol == "tcp" && !seen[binding.target] {
			seen[binding.target] = true
			targets = append(targets, binding.target)
		}
	}
	return targets
}

func authorizedForwards(manual []client.Forward, catalog []devicecatalog.Service) []client.Forward {
	var out []client.Forward
	for _, s := range catalog {
		ip, err := netip.ParseAddr(s.VirtualIP)
		if err != nil || s.Port < 1 || s.Port > 65535 {
			continue
		}
		target := netip.AddrPortFrom(ip, uint16(s.Port))
		for _, f := range manual {
			if f.Proto == s.Proto && f.Target == target {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

func bindServices(p *client.Profile, catalog []devicecatalog.Service) ([]serviceBinding, []client.Forward, error) {
	bindings := make([]serviceBinding, 0, len(catalog)+len(p.Forwards))
	auto := make([]client.Forward, 0, len(catalog))
	for _, s := range catalog {
		ip, err := netip.ParseAddr(s.VirtualIP)
		if err != nil || s.Port < 1 || s.Port > 65535 {
			return nil, nil, ErrCatalog
		}
		target := netip.AddrPortFrom(ip, uint16(s.Port))
		f := client.Forward{Proto: s.Proto, Listen: netip.MustParseAddrPort("127.0.0.1:1"), Target: target}
		if p.CheckForward(f, false) != nil {
			return nil, nil, ErrCatalog
		}
		// Reuse an explicit forward to the same service if there is one. The
		// remaining services get independently assigned loopback ports.
		var listen netip.AddrPort
		for _, manual := range p.Forwards {
			if manual.Proto == f.Proto && manual.Target == target {
				listen = manual.Listen
				break
			}
		}
		if !listen.IsValid() {
			f.Listen = netip.MustParseAddrPort("127.0.0.1:0")
			auto = append(auto, f)
		}
		bindings = append(bindings, serviceBinding{
			service: Service{ID: s.ID, Name: s.Name, Kind: serviceKind(s.Proto, uint16(s.Port)), Protocol: s.Proto},
			target:  target, listen: listen,
		})
	}
	for _, f := range p.Forwards {
		if p.CatalogVersion != 0 {
			break
		}
		used := false
		for _, b := range bindings {
			if b.service.Protocol == f.Proto && b.target == f.Target && b.listen == f.Listen {
				used = true
				break
			}
		}
		if used {
			continue
		}
		// A stable hash avoids exposing address metadata through the UI ID.
		hash := sha256.Sum256([]byte(f.Proto + ":" + f.Listen.String() + ":" + f.Target.String()))
		id := "manual:" + hex.EncodeToString(hash[:12])
		bindings = append(bindings, serviceBinding{
			service: Service{ID: id, Name: "本地服务 " + strconv.Itoa(len(bindings)+1), Kind: serviceKind(f.Proto, f.Target.Port()), Protocol: f.Proto},
			target:  f.Target, listen: f.Listen,
		})
	}
	if len(p.Forwards)+len(auto) > client.MaxForwards {
		return nil, nil, ErrTooManyServices
	}
	return bindings, auto, nil
}

func serviceActions(bindings []serviceBinding, forwards []client.ForwardStatus) []Service {
	out := make([]Service, 0, len(bindings))
	for _, b := range bindings {
		for _, f := range forwards {
			if f.Proto != b.service.Protocol || f.Target != b.target.String() {
				continue
			}
			listen, err := netip.ParseAddrPort(f.Listen)
			if err != nil || !listen.Addr().Is4() || !listen.Addr().IsLoopback() || listen.Port() == 0 {
				continue
			}
			if b.listen.IsValid() && b.listen != listen {
				continue
			}
			s := b.service
			s.LocalAddress = listen.String()
			if s.Kind == "http" || s.Kind == "https" {
				s.URL = s.Kind + "://" + s.LocalAddress + "/"
			}
			out = append(out, s)
			break
		}
	}
	return out
}

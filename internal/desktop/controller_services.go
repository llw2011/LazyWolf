package desktop

import (
	"context"
	"encoding/hex"
	"net/netip"
	"strings"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
)

// The live launcher owns automatic listeners, including HTTP adaptation.
// Select the same adapter for matching user-configured fixed listeners.
func httpServiceTargets(forwards []client.Forward) []netip.AddrPort {
	var targets []netip.AddrPort
	seen := make(map[netip.AddrPort]bool)
	for _, f := range forwards {
		if client.ServiceKind(f.Proto, f.Target.Port()) == "http" && !seen[f.Target] {
			seen[f.Target] = true
			targets = append(targets, f.Target)
		}
	}
	return targets
}

// Keep one explicit listener per approved virtual target. The live launcher
// binds every other grant to ephemeral loopback and retires it on withdrawal.
func authorizedForwards(p *client.Profile, catalog []devicecatalog.Service) ([]client.Forward, error) {
	if len(catalog) > devicecatalog.MaxServices {
		return nil, ErrTooManyServices
	}
	var ports int
	for _, s := range catalog {
		if !s.Browser {
			ports++
		}
	}
	if ports > client.MaxForwards {
		return nil, ErrTooManyServices
	}
	var out []client.Forward
	for _, s := range catalog {
		if s.Browser {
			continue
		}
		ip, err := netip.ParseAddr(s.VirtualIP)
		if err != nil || s.Port < 1 || s.Port > 65535 {
			return nil, ErrCatalog
		}
		target := netip.AddrPortFrom(ip, uint16(s.Port))
		f := client.Forward{Proto: s.Proto, Listen: netip.MustParseAddrPort("127.0.0.1:1"), Target: target}
		if p.CheckForward(f, false) != nil {
			return nil, ErrCatalog
		}
		for _, manual := range p.Forwards {
			if manual.Proto == s.Proto && manual.Target == target {
				out = append(out, manual)
				break
			}
		}
	}
	return out, nil
}

// A fixed forward can outlive its grant. Only live launch rows may become
// desktop actions. Every port must reference a listener in the same snapshot.
func serviceList(st client.LiveStatus) []Service {
	type listener struct{ protocol, address string }
	listening := make(map[listener]bool, len(st.Forwards))
	for _, fw := range st.Forwards {
		listening[listener{fw.Proto, fw.Listen}] = true
	}
	var rows []Service
	for _, app := range st.Launch {
		if client.IsWindowKind(app.Kind) {
			window := Service{ID: app.ID, Name: app.Name, Kind: app.Kind, Protocol: app.Protocol, LocalAddress: app.LocalAddress}
			if window.IsWindow() {
				rows = append(rows, window)
			}
			continue
		}
		addr, err := netip.ParseAddrPort(app.LocalAddress)
		key := listener{app.Protocol, app.LocalAddress}
		if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 || !listening[key] {
			continue
		}
		delete(listening, key)
		s := Service{ID: app.ID, Name: app.Name, Kind: app.Kind, Protocol: app.Protocol, LocalAddress: app.LocalAddress}
		if s.Kind == "http" || s.Kind == "https" {
			s.URL = s.Kind + "://" + s.LocalAddress + "/"
		}
		rows = append(rows, s)
	}
	return rows
}

// IsWindow rejects mixed listener/window records at every desktop entry.
func (s Service) IsWindow() bool {
	if !client.IsWindowKind(s.Kind) || s.Protocol != "window" || s.LocalAddress != "" || s.URL != "" || len(s.ID) != 32 || strings.ToLower(s.ID) != s.ID {
		return false
	}
	_, err := hex.DecodeString(s.ID)
	return err == nil
}

func (c *Controller) OpenWindow(ctx context.Context, s Service, size devicecatalog.WindowSize) (client.WindowStream, error) {
	c.mu.Lock()
	if !s.IsWindow() || !size.Valid() || !c.canLaunchLocked(s) {
		c.mu.Unlock()
		return nil, devicecatalog.ErrAuth
	}
	t, ok := c.session.tunnel.(interface {
		OpenWindow(context.Context, string, devicecatalog.WindowSize) (client.WindowStream, error)
	})
	c.mu.Unlock()
	if !ok {
		return nil, devicecatalog.ErrUnsupported
	}
	return t.OpenWindow(ctx, s.ID, size)
}

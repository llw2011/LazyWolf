package console

import (
	"net"
	"net/netip"
	"strconv"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/store"
)

// suggestedConnectEndpoints lists WireGuard host:port values derived from
// advertised console hosts and the running UDP listen port. Public reverse-
// proxy hostnames (a different port than the console listen port) are
// preferred; loopback and link-local addresses are omitted. When both DNS
// names and raw IPs are present, only the DNS names are kept so a family
// invite uses the already-configured public hostname.
func (s *Server) suggestedConnectEndpoints() []string {
	return suggestedConnectEndpoints(s.advertisedHosts(), s.runningWGPort())
}

func (s *Server) runningWGPort() uint16 {
	set := s.st.Settings()
	if runtimeRunning(s.cfg.Runtime) {
		set = s.cfg.Runtime.RunningSettings()
	}
	if set.ListenPort != 0 {
		return set.ListenPort
	}
	saved := s.st.Settings()
	if saved.ListenPort != 0 {
		return saved.ListenPort
	}
	return store.DefaultSettings().ListenPort
}

func (s *Server) preferredConnectEndpoint() (string, bool) {
	all := s.suggestedConnectEndpoints()
	if len(all) == 0 {
		return "", false
	}
	return all[0], len(all) == 1
}

// ensureConnectEndpoint writes a suggested endpoint when the admin has not
// set one, so a family invite can be issued after naming the device.
func (s *Server) ensureConnectEndpoint() error {
	if s.st.Settings().Endpoint != "" {
		return nil
	}
	ep, _ := s.preferredConnectEndpoint()
	if ep == "" {
		return nil
	}
	_, _, err := s.st.SetEndpointIfEmpty(ep)
	return err
}

func suggestedConnectEndpoints(hosts []string, wgPort uint16) []string {
	if wgPort == 0 {
		wgPort = store.DefaultSettings().ListenPort
	}
	port := strconv.Itoa(int(wgPort))
	public, lan := connectHostnames(hosts)
	names := public
	if len(names) == 0 {
		names = lan
	}
	var dns, ips []string
	for _, host := range names {
		if _, err := netip.ParseAddr(host); err == nil {
			ips = append(ips, host)
			continue
		}
		dns = append(dns, host)
	}
	chosen := dns
	if len(chosen) == 0 {
		chosen = ips
	}
	out := make([]string, 0, len(chosen))
	seen := map[string]bool{}
	for _, host := range chosen {
		ep := net.JoinHostPort(host, port)
		if err := store.ValidateEndpoint(ep); err != nil {
			continue
		}
		if seen[ep] {
			continue
		}
		seen[ep] = true
		out = append(out, ep)
	}
	return out
}

func connectHostnames(hosts []string) (public, lan []string) {
	listenPort, _ := listenPortFromHosts(hosts)
	seenPublic, seenLAN := map[string]bool{}, map[string]bool{}
	add := func(list *[]string, seen map[string]bool, host string) {
		if seen[host] {
			return
		}
		seen[host] = true
		*list = append(*list, host)
	}
	for _, h := range hosts {
		host, port, err := net.SplitHostPort(h)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(host); err == nil && a.IsLinkLocalUnicast() {
			continue
		}
		if claimuri.IsLoopbackHost(host) {
			continue
		}
		if listenPort != "" && port != listenPort {
			add(&public, seenPublic, host)
			continue
		}
		add(&lan, seenLAN, host)
	}
	return public, lan
}

package console

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"lazywolf/internal/store"
)

// frontDoorFile is a one-line host:port remembered when an admin signs in
// through the public reverse proxy. Claims reuse that front-door TCP port
// for the embedded TLS backup path so devices dial an already-open entry
// instead of RelayListen (which stays local behind nginx).
const frontDoorFile = "front-door"

func (s *Server) frontDoorPath() string {
	return filepath.Join(s.st.Dir(), frontDoorFile)
}

// loadFrontDoor returns the remembered public host:port, or "".
func (s *Server) loadFrontDoor() string {
	b, err := os.ReadFile(s.frontDoorPath())
	if err != nil {
		return ""
	}
	ep := strings.TrimSpace(string(b))
	if err := store.ValidateEndpoint(ep); err != nil {
		return ""
	}
	return ep
}

// rememberFrontDoor persists hostPort and fills settings.endpoint when empty.
func (s *Server) rememberFrontDoor(hostPort string) {
	if err := store.ValidateEndpoint(hostPort); err != nil {
		return
	}
	cur := s.loadFrontDoor()
	if !strings.EqualFold(cur, hostPort) {
		_ = os.WriteFile(s.frontDoorPath(), []byte(hostPort+"\n"), 0o600)
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" {
		return
	}
	wg := s.runningWGPort()
	if wg == 0 {
		return
	}
	ep := net.JoinHostPort(host, strconv.Itoa(int(wg)))
	_, _, _ = s.st.SetEndpointIfEmpty(ep)
}

// embeddedRelayDial returns host:port devices should dial for the embedded
// TLS backup. Prefer the remembered front-door port when its host matches
// the WireGuard endpoint host so UDP-blocked phones reuse the HTTPS entry.
func (s *Server) embeddedRelayDial(set store.Settings) (hostport string) {
	if set.RelayListen == "" {
		return ""
	}
	host := ""
	if set.Endpoint != "" {
		host, _, _ = net.SplitHostPort(set.Endpoint)
	}
	_, listenPort, err := net.SplitHostPort(set.RelayListen)
	if err != nil || host == "" || listenPort == "" {
		return ""
	}
	port := listenPort
	if fd := s.loadFrontDoor(); fd != "" {
		fdHost, fdPort, err := net.SplitHostPort(fd)
		if err == nil && fdPort != "" && strings.EqualFold(fdHost, host) {
			port = fdPort
		}
	} else {
		for _, h := range s.advertisedHosts() {
			ah, ap, err := net.SplitHostPort(h)
			if err != nil || ap == "" {
				continue
			}
			if strings.EqualFold(ah, host) && s.reverseProxyHost(h) {
				port = ap
				break
			}
		}
	}
	return net.JoinHostPort(host, port)
}
package console

import (
	"os"
	"strings"

	"lazywolf/internal/homebrowser/browserhost"
)

// Shared by the administrator's snapshot and event stream. Send explicit
// empty values too, so a recovered session clears stale failure details.
func (s *Server) addHomeStatus(out map[string]any) {
	name, _ := os.Hostname()
	out["home_host"] = strings.TrimSpace(name)
	out["home_ipv4"] = ""
	if s.cfg.HomeIPv4 != nil {
		out["home_ipv4"] = s.cfg.HomeIPv4()
	}
	reason := "https_required"
	if s.cfg.TLS {
		reason = browserhost.UnavailableReason()
	}
	out["browser_available"] = reason == ""
	out["browser_reason"] = reason
	// This is a separate hint, never an authorization or connectivity
	// decision. Only report configured, loopback-only browser targets.
	missing := []string{}
	var closed func(uint16) bool
	if s.cfg.LoopbackClosed != nil {
		for _, sv := range s.st.Services() {
			if !sv.IsBrowser() || sv.TargetHost != "127.0.0.1" {
				continue
			}
			if closed == nil {
				closed = s.cfg.LoopbackClosed()
			}
			if closed != nil && closed(sv.TargetPort) {
				missing = append(missing, sv.ID)
			}
		}
	}
	out["browser_sites_stopped"] = missing
}

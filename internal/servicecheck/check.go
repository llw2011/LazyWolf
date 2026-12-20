// Package servicecheck defines the closed list of read-only Windows checks.
// Neither a remote command nor a free-form service name crosses the boundary.
package servicecheck

import "slices"

const Path = "/v1/service-status/"

// Names returns a copy of the device allowlist for the permission editor.
func Names() [5]string {
	return [...]string{"LazyWolfClient", "LazyWolf", "LazyWolfRelay", "TermService", "sshd"}
}

// Known is the device's allowlist as well as the console's vocabulary.
func Known(service string) bool {
	names := Names()
	return slices.Contains(names[:], service)
}

// ValidState is the entire successful wire format. Never forward diagnostics,
// paths, process IDs or other details returned by the operating system.
func ValidState(state string) bool {
	switch state {
	case "running", "stopped", "paused", "transition", "not_installed":
		return true
	}
	return false
}

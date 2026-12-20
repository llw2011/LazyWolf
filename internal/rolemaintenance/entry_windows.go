//go:build windows

package rolemaintenance

import "lazywolf/internal/localhostrole"

// Entry describes what the signed installer and the desktop can safely
// offer. The runtime may be identifiable without a verified local action.
type Entry string

const (
	NoInstall Entry = "absent"
	Manage    Entry = "running"
	Inactive  Entry = "stopped"
	Review    Entry = "review"
)

func (v Overview) HostEntry() Entry {
	switch {
	case v.Host.State == Running && v.Console == localhostrole.Running:
		return Manage
	case v.Host.State == Stopped && v.Console == localhostrole.Stopped:
		return Inactive
	case v.Host.State == Absent && !v.HostInstall.Installed && v.HostInstall.Problem == "":
		switch v.Console {
		// An uninstall may retain DATA. It has no running host to manage.
		// The explicit creation flow still checks Retained before installing.
		case localhostrole.Missing, localhostrole.Retained, localhostrole.PortBusy, localhostrole.UDPBusy:
			return NoInstall
		}
	}
	return Review
}

func (v Overview) RelayEntry() Entry {
	if CanManageRelay(v) {
		if v.Relay.State == Stopped {
			return Inactive
		}
		return Manage
	}
	if v.Relay.State == Absent && !v.RelayInstall.Installed && v.RelayInstall.Problem == "" {
		return NoInstall
	}
	return Review
}

func (v Overview) EmbeddedEntry() Entry {
	switch v.Embedded.State {
	case Running:
		if v.Host.State == Running {
			return Manage
		}
	case Stopped, Absent:
		return NoInstall
	}
	return Review
}

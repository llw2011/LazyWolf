//go:build windows

package main

import (
	"strings"
	"testing"

	"lazywolf/internal/localhostrole"
	"lazywolf/internal/rolemaintenance"
)

func TestSetupRolesProtocol(t *testing.T) {
	none := rolemaintenance.Runtime{State: rolemaintenance.Absent}
	for _, tc := range []struct {
		desktop string
		local   rolemaintenance.Overview
		want    string
	}{
		{"absent", rolemaintenance.Overview{Host: none, Embedded: none, Relay: none, Console: localhostrole.Missing},
			"LWROLES1\nabsent\nabsent\nabsent\nabsent\n"},
		{"installed", rolemaintenance.Overview{
			Host:     rolemaintenance.Runtime{State: rolemaintenance.Running, Version: "0.1.69"},
			Embedded: rolemaintenance.Runtime{State: rolemaintenance.Running, Port: 9443},
			Relay:    none,
			Console:  localhostrole.Running,
		}, "LWROLES1\ninstalled\nrunning\nrunning\nabsent\n"},
		{"managed", rolemaintenance.Overview{
			Host:     rolemaintenance.Runtime{State: rolemaintenance.Stopped},
			Embedded: none,
			Relay:    rolemaintenance.Runtime{State: rolemaintenance.Running, ForegroundPID: 42},
			Console:  localhostrole.Stopped,
		}, "LWROLES1\nmanaged\nstopped\nabsent\nreview\n"},
		{"review", rolemaintenance.Overview{}, "LWROLES1\nreview\nreview\nreview\nreview\n"},
	} {
		var out strings.Builder
		if err := writeRoles(&out, tc.desktop, tc.local); err != nil || out.String() != tc.want {
			t.Errorf("setup %s got %q, %v; want %q", tc.desktop, out.String(), err, tc.want)
		}
	}
}

func TestSetupRejectsMalformedCommands(t *testing.T) {
	for _, args := range [][]string{
		nil, {"-setup-roles", "host"}, {"-setup-open"}, {"-setup-open", "unknown"},
		{"-setup-open", "https://example.invalid/"}, {"-setup-open", "relay", "extra"},
	} {
		if code := setupAction(args); code != 2 {
			t.Errorf("args %q returned %d, want usage error", args, code)
		}
	}
}

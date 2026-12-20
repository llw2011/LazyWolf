//go:build windows

package rolemaintenance

import (
	"context"
	"errors"
	"testing"
)

func TestRelayManagerRequiresVerifiedLocalInstall(t *testing.T) {
	running := Overview{
		RelayInstall: Info{Role: Relay, Installed: true, Running: true, pid: 112, identity: "verified"},
		Relay:        Runtime{State: Running},
	}
	stopped := running
	stopped.RelayInstall.Running = false
	stopped.RelayInstall.pid = 0
	stopped.Relay.State = Stopped
	if !CanManageRelay(running) || !CanManageRelay(stopped) {
		t.Fatal("verified service lost access to its panel")
	}
	for name, mutate := range map[string]func(*Overview){
		"wrong role":    func(v *Overview) { v.RelayInstall.Role = Host },
		"manual":        func(v *Overview) { v.Relay.ForegroundPID = 112 },
		"missing":       func(v *Overview) { v.RelayInstall.Installed = false },
		"unverified":    func(v *Overview) { v.RelayInstall.identity = "" },
		"damaged":       func(v *Overview) { v.RelayInstall.Problem = unsafeInstall },
		"no process":    func(v *Overview) { v.RelayInstall.pid = 0 },
		"disappeared":   func(v *Overview) { v.Relay.State = Absent },
		"transition":    func(v *Overview) { v.Relay.State = Changing },
		"unknown":       func(v *Overview) { v.Relay.State = Unknown },
		"changed":       func(v *Overview) { v.Relay.State = Stopped },
		"embedded only": func(v *Overview) { *v = Overview{Embedded: Runtime{State: Running}} },
	} {
		t.Run(name, func(t *testing.T) {
			v := running
			mutate(&v)
			if CanManageRelay(v) {
				t.Fatal("display state authorized a management launch")
			}
		})
	}
}

func TestRelayManagerCanceledBeforeLaunch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := OpenRelayManager(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled operation did not return immediately")
	}
}

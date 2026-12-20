package main

import (
	"context"
	"net"
	"strings"

	"lazywolf/internal/console"
	"lazywolf/internal/engine"
	"lazywolf/internal/store"
)

// engineRuntime shows the engine to the console (which does not import
// the engine package).
type engineRuntime struct{ e *engine.Engine }

func (r engineRuntime) Running() bool { return r.e.Running() }

func (r engineRuntime) RunningSettings() store.Settings { return r.e.RunningSettings() }

func (r engineRuntime) Status() console.RuntimeStatus { return toConsoleStatus(r.e.Status()) }

func (r engineRuntime) SubscribeRateWarnings() (<-chan struct{}, func()) {
	return r.e.SubscribeRateWarnings()
}

func (r engineRuntime) RateWarnings() []console.RateWarning {
	return toConsoleWarnings(r.e.RateWarnings())
}

func (r engineRuntime) SubscribePresence() (<-chan struct{}, func()) {
	return r.e.SubscribePresence()
}

func (r engineRuntime) DialFolderHelper(ctx context.Context, deviceID string) (net.Conn, error) {
	return r.e.DialFolderHelper(ctx, deviceID)
}

func toConsoleWarnings(warnings []engine.RateWarning) []console.RateWarning {
	out := make([]console.RateWarning, 0, len(warnings))
	for _, w := range warnings {
		out = append(out, console.RateWarning{At: w.At, DeviceName: w.DeviceName, ServiceName: w.ServiceName, CooldownSeconds: w.Cooldown.Seconds()})
	}
	return out
}

func toConsoleStatus(s engine.Status) console.RuntimeStatus {
	out := console.RuntimeStatus{ListenPort: s.ListenPort, Flows: s.Flows, Peers: make([]console.PeerStatus, 0, len(s.Peers))}
	if s.DNSUpstream.IsValid() {
		out.DNSUpstream = s.DNSUpstream.String()
	}
	for _, p := range s.Peers {
		ps := console.PeerStatus{DeviceID: p.DeviceID, Name: p.Name, TunnelIP: p.TunnelIP.String(),
			RxBytes: p.RxBytes, TxBytes: p.TxBytes, Flows: p.Flows}
		if !p.LastHandshake.IsZero() {
			t := p.LastHandshake
			ps.LastHandshake = &t
		}
		if p.Endpoint.IsValid() {
			ps.Endpoint = p.Endpoint.String()
		}
		out.Peers = append(out.Peers, ps)
	}
	out.RateWarnings = toConsoleWarnings(s.RateWarnings)
	return out
}

// splitList splits a comma-separated flag value, dropping empty items.
func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

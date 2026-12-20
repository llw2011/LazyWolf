package main

import (
	"context"
	"io"
	"time"

	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/relaypair"
)

type relayHandler struct{}

// The service owns the pipe, both listening sockets and the private key.
// The start notification is emitted only after all three endpoints exist.
func (relayHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending, WaitHint: 15000}
	exe, err := verifiedPanelPath()
	if err != nil {
		return true, 1
	}
	dir := relayData(exe)
	cfg, err := readSettings(dir)
	if err != nil || !cfg.valid() {
		return true, 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ops := make(chan func(*manager))
	panel := &panelOwner{address: cfg.options(dir).public}
	stop, err := startRelayPipe(ctx, func(action string) (panelState, error) {
		reply := make(chan panelState, 1)
		select {
		case ops <- func(admin *manager) { reply <- panel.action(admin, action) }:
		case <-ctx.Done():
			return panelState{}, errUnowned
		}
		select {
		case state := <-reply:
			if state.Address == "" {
				return panelState{}, relaypair.ErrRejected
			}
			return state, nil
		case <-ctx.Done():
			return panelState{}, errUnowned
		}
	})
	if err != nil {
		return true, 3
	}
	defer func() { cancel(); stop() }()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg.options(dir), nil, io.Discard, ops, func() { close(ready) }) }()
	for {
		select {
		case <-ready:
			ready = nil
			changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
		case r, ok := <-requests:
			if !ok || r.Cmd == svc.Stop || r.Cmd == svc.Shutdown {
				changes <- svc.Status{State: svc.StopPending, WaitHint: 15000}
				cancel()
				<-done
				return false, 0
			}
			if r.Cmd == svc.Interrogate {
				changes <- r.CurrentStatus
			}
		case <-done:
			return true, 4
		}
	}
}

// Only serve's management loop calls action. Codes are returned once to
// the issuing panel and never written to a file, stdout or the event log.
type panelOwner struct {
	address  string
	previous relaypair.HostKey
	expiry   time.Time
}

func (p *panelOwner) action(admin *manager, action string) panelState {
	owner := func() relaypair.HostKey {
		hosts := admin.registry.Hosts()
		if len(hosts) == 1 {
			return hosts[0]
		}
		return relaypair.HostKey{}
	}
	before := owner()
	if before != p.previous || !time.Now().Before(p.expiry) {
		admin.cancel()
	}
	state := panelState{Address: p.address}
	switch action {
	case "STATUS":
	case "INVITE", "ROTATE":
		deadline := time.Now().Add(inviteTTL)
		if !admin.newInvitation(action == "ROTATE", false) {
			return panelState{}
		}
		p.previous = before
		p.expiry = deadline
		state.Code = admin.pending.Link()
	case "CANCEL":
		admin.cancel()
	case "REVOKE":
		if admin.command("REVOKE") != "REVOKE OK" {
			return panelState{}
		}
	default:
		return panelState{}
	}
	after := owner()
	state.Paired = after != (relaypair.HostKey{})
	state.Online = state.Paired && admin.registry.Online()
	if after != p.previous {
		admin.cancel()
	}
	if admin.pending != (relaypair.Invitation{}) {
		state.Expires = p.expiry.Unix()
	}
	return state
}

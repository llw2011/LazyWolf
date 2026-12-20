package client

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/tunnel"
)

// RunServiceProfile runs a single managed connection until cancellation.
// The caller owns the restricted machine-scope blob for the entire run.
// Forwarding, relay and peer policy come exclusively from that snapshot
// and the pinned catalog. No user profile files are read or written.
func RunServiceProfile(ctx context.Context, blob []byte, opt RunOptions) error {
	if len(opt.Extra)+len(opt.AutoForwards)+len(opt.HTTPServices)+len(opt.Peers) != 0 ||
		opt.AllowLAN || opt.Enhanced || opt.launchCatalog != nil || opt.PathForce != "" || opt.DNS.IsValid() ||
		opt.Relay.Addr != "" || !opt.Relay.Pin.IsZero() || opt.Relay.Secret != nil || opt.Relay.Dial != nil {
		return errors.New("client: managed connection does not accept runtime policy overrides")
	}
	ctx, cancel := opt.untilRefusal(ctx)
	defer cancel()
	t, err := startServiceTunnel(ctx, blob, opt)
	if err != nil || t == nil {
		return err
	}
	var checks sync.WaitGroup
	if opt.ManagedRecheck != nil && t.profile.CatalogVersion == devicecatalog.Version {
		// Only one local listener owns the check. Drain it before closing
		// this tunnel and returning its sealed snapshot to the SCM host.
		checks.Go(func() {
			opt.ManagedRecheck(ctx, func() error { return t.recheckManaged(ctx, blob) })
		})
	}
	if opt.ManagedWindows != nil && t.opt.windowToken != nil && ctx.Err() == nil {
		opt.ManagedWindows(ctx, t)
	}
	<-ctx.Done()
	checks.Wait()
	err = t.Close()
	if errors.Is(context.Cause(ctx), devicecatalog.ErrDeviceUnauthorized) {
		return devicecatalog.ErrDeviceUnauthorized
	}
	return err
}

// Use this run's original machine snapshot and discovered mount, never a
// similarly named profile or credentials belonging to the desktop account.
func (t *Tunnel) recheckManaged(ctx context.Context, blob []byte) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	m, err := openServiceProfile(blob)
	if err != nil {
		return err
	}
	defer m.zero()
	m.Profile.APIPrefix = t.profile.APIPrefix
	receive := t.CatalogReceiver()
	reply, _, err := fetchCatalog(ctx, &m.Profile, &m.keys, t.opt.windowToken != nil)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch {
	case errors.Is(err, devicecatalog.ErrDeviceUnauthorized):
		t.opt.OnDeviceUnauthorized()
	case err == nil:
		receive(reply)
		if t.opt.OnStatus != nil {
			// A shortcut may be waiting for this reply. Publish any changed
			// grants before returning, not after the usual status debounce.
			t.opt.OnStatus(t.Snapshot())
		}
	}
	return err
}

// Unlike a one-shot CLI run, SCM can start us before DNS or a network
// interface exists. Only retry failed bootstrap, never poll a running
// tunnel. Once started, the normal network and push listeners take over.
func startServiceTunnel(ctx context.Context, blob []byte, opt RunOptions) (*Tunnel, error) {
	started := time.Now().UTC()
	delay := 2 * time.Second
	var changed chan struct{}
	for step := 1; ctx.Err() == nil; step++ {
		t, err := tryServiceTunnel(ctx, blob, opt)
		if err == nil {
			return t, nil
		}
		if ctx.Err() != nil {
			break
		}
		throttled := errors.Is(err, devicecatalog.ErrThrottled)
		var dns *net.DNSError
		if !throttled && !errors.Is(err, devicecatalog.ErrUnavailable) &&
			!errors.Is(err, tunnel.ErrTransientUDPListen) && !errors.As(err, &dns) {
			return nil, err // includes authorization, pin, route and listener errors
		}
		if changed == nil {
			changed = make(chan struct{}, 1)
			if stop, err := startNetNotify(func() {
				select {
				case changed <- struct{}{}:
				default:
				}
			}); err == nil {
				defer stop()
			}
		}
		wait, wake := delay, changed
		if throttled {
			wait, wake = time.Minute, nil
		}
		opt.logf("client: connection temporarily unavailable, retry in %s", wait)
		if opt.OnStatus != nil {
			now := time.Now().UTC()
			opt.OnStatus(LiveStatus{
				Schema: LiveSchema, PID: os.Getpid(), Started: started, Updated: now,
				EndpointError: "connection temporarily unavailable",
				BackoffStep:   step, NextAttempt: now.Add(wait), NextBackoff: wait.String(),
			})
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-wake:
		case <-timer.C:
		}
		timer.Stop()
		delay = min(2*delay, 30*time.Second)
	}
	return nil, nil
}

func tryServiceTunnel(ctx context.Context, blob []byte, opt RunOptions) (*Tunnel, error) {
	m, err := openServiceProfile(blob)
	if err != nil {
		return nil, err
	}
	defer m.zero() // also wipe before a retry wait
	windows := opt.ManagedWindows != nil
	plan, err := connectPlanFor(ctx, &m.Profile, &m.keys, windows)
	if err != nil {
		return nil, err
	}
	run := RunOptions{
		OnDeviceUnauthorized: opt.OnDeviceUnauthorized,
		launchCatalog:        &plan.Catalog,
		Extra:                m.Extra, BindAddr: opt.BindAddr, DisableInboundBridge: opt.DisableInboundBridge,
		Logf: opt.Logf, OnStatus: opt.OnStatus, StatusDelay: opt.StatusDelay,
		DialTimeout: opt.DialTimeout, HalfCloseTimeout: opt.HalfCloseTimeout,
		UDPIdleTimeout: opt.UDPIdleTimeout, MaxUDPSessions: opt.MaxUDPSessions,
	}
	if windows && m.Profile.CatalogVersion != 0 {
		// Unseal only for an explicit launch. Neither the desktop process nor
		// the service status file ever receives any device or window secret.
		run.windowToken = func(service string) ([32]byte, error) {
			capsule, err := openServiceProfile(blob)
			if err != nil {
				return [32]byte{}, devicecatalog.ErrAuth
			}
			defer capsule.zero()
			return devicecatalog.DeriveWindowToken(capsule.keys.PresharedKey, capsule.Profile.ServerPublicKey, capsule.Profile.DeviceID, service)
		}
	}
	// The SCM host has verified the installed executable before reading
	// its snapshot. Protect the entire installation, including private/.
	if exe, err := os.Executable(); err == nil && filepath.IsAbs(exe) {
		run.serviceDir = filepath.Dir(exe)
	}
	if m.Profile.RelayURL != "" {
		pin, err := tlspin.Parse(m.Profile.RelaySPKISHA256)
		if err != nil {
			return nil, errServiceProfile
		}
		run.Relay = RelayDial{Addr: m.Profile.RelayURL, Pin: pin, Secret: m.hello[:]}
	}
	return startPlannedTunnel(ctx, &m.Profile, &m.keys, "", run, plan)
}

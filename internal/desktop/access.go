package desktop

import (
	"context"
	"errors"
	"time"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
)

type accessIdentity struct {
	origin, pin, device string
	server              keys.PublicKey
	version             int
}

func identityOf(p *client.Profile) accessIdentity {
	return accessIdentity{p.ConsoleOrigin, p.ConsoleSPKISHA256, p.DeviceID, p.ServerPublicKey, p.CatalogVersion}
}

// checkProfileAccess reads the pinned catalog once. It does not open a watch,
// claim presence, save a prefix or create a tunnel. Empty grants are valid.
func checkProfileAccess(ctx context.Context, data, name string, active *session) (devicecatalog.Reply, error) {
	var empty devicecatalog.Reply
	p, err := client.Load(data, name)
	if err != nil {
		return empty, ErrProfile
	}
	identity := identityOf(p)
	if active != nil && active.identity != identity {
		return empty, context.Canceled
	}
	if p.CatalogVersion == 0 {
		return empty, devicecatalog.ErrUnsupported
	}
	dir, _ := client.Dir(data, name)
	secrets, err := client.LoadSecrets(dir)
	if err != nil {
		return empty, ErrSecrets
	}
	defer secrets.Zero()
	check, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	reply, _, err := client.FetchDesktopCatalog(check, p, &secrets)
	if ctx.Err() != nil {
		return empty, context.Canceled
	}
	// The name may already have been reused by another local process.
	current, readErr := client.Load(data, name)
	if readErr != nil || identityOf(current) != identity {
		return empty, context.Canceled
	}
	switch {
	case errors.Is(err, devicecatalog.ErrDeviceUnauthorized):
		return empty, ErrRevoked
	case err != nil:
		return empty, ErrCatalog
	default:
		return reply, nil
	}
}

// RecheckAccess never holds the operation lock across a network request.
// A newer selection or session owns its own verdict, even for the same name.
func (c *Controller) RecheckAccess(ctx context.Context, name string) error {
	c.mu.Lock()
	if c.closed || c.state.Busy || c.state.Selected != name || c.session != nil && (!c.session.ready || c.session.stopping) {
		c.mu.Unlock()
		return context.Canceled
	}
	c.accessVersion++
	run, version := c.session, c.accessVersion
	c.mu.Unlock()
	var receive func(devicecatalog.Reply)
	if run != nil {
		if watcher, ok := run.tunnel.(interface {
			CatalogReceiver() func(devicecatalog.Reply)
		}); ok {
			receive = watcher.CatalogReceiver()
		}
	}
	reply, err := checkProfileAccess(ctx, c.dataDir, name, run)
	c.mu.Lock()
	if ctx.Err() != nil || c.closed || c.state.Busy || c.state.Selected != name || run != c.session || version != c.accessVersion {
		c.mu.Unlock()
		return context.Canceled
	}
	if errors.Is(err, ErrRevoked) {
		if run != nil {
			c.denySessionLocked(run)
		} else {
			c.state.State, c.state.Message, c.state.Services = StateRevoked, "", nil
			c.publishLocked()
		}
	} else if err == nil && run == nil && c.state.State == StateRevoked {
		c.state.State, c.state.Message = StateIdle, ""
		c.publishLocked()
	}
	c.mu.Unlock()
	// CatalogReceiver belongs to the exact running tunnel and discards an
	// obsolete read if a newer grant notification arrived while fetching.
	if err == nil && receive != nil {
		receive(reply)
	}
	return err
}

func (c *Controller) denySession(s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.denySessionLocked(s)
}

func (c *Controller) denySessionLocked(s *session) {
	if c.closed || c.session != s || s.stopping || s.ctx.Err() != nil {
		return
	}
	s.stopping, s.revoked = true, true
	c.stopVersion++
	c.state.State, c.state.Busy, c.state.Services, c.state.Message = StateRevoked, true, nil, ""
	c.publishLocked()
	// Closing a tunnel waits for its catalog worker, which can be the caller.
	go c.stopSession(s)
}

package relaypair

import (
	"context"
	"errors"
	"os"
	"sync"
)

var ErrPending = errors.New("confirm or cancel the pending relay pairing first")

// Host is the single owner of a private pairing directory. The confirmed
// identity and a staged identity can coexist, but a code is never persisted.
// Confirmation alone does not change routing or grant device access.
type Host struct {
	dir string
	mu  sync.Mutex
}

func OpenHost(dir string) (*Host, error) {
	for _, name := range []string{identityFile, pendingFile} {
		if _, err := identityPath(dir, name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, ErrRejected
		}
	}
	return &Host{dir: dir}, nil
}

// Connect accepts either a full invitation or an address with a pairing code.
// Store the new private identity before transmitting its public key. A crash
// can therefore never leave the relay's only valid key known solely in RAM.
func (h *Host) Connect(ctx context.Context, input, manualAddress string) error {
	return h.connect(ctx, input, manualAddress, "")
}

// ConnectEntry checks the advertised device address against the pinned
// relay before sending the single-use invitation or replacing a live key.
func (h *Host) ConnectEntry(ctx context.Context, input, public string) error {
	addr, err := Address(public)
	if err != nil {
		return err
	}
	return h.connect(ctx, input, "", addr)
}

func (h *Host) connect(ctx context.Context, input, manualAddress, public string) error {
	i, err := Parse(input, manualAddress)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := identityPath(h.dir, pendingFile); err == nil {
		return ErrPending
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrRejected
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	id, err := NewIdentity()
	if err != nil {
		return err
	}
	defer id.Close()
	if public != "" {
		id.entry = public
		if err := i.target.exchange(ctx, id, checkBinding, entryBinding(public)); err != nil {
			return err
		}
	}
	if err = id.save(h.dir, pendingFile, i.Target()); err != nil {
		return err
	}
	if err = i.Pair(ctx, id); err != nil {
		if errors.Is(err, ErrUnconfirmed) {
			return err
		}
		if cleanup := h.discard(); cleanup != nil {
			return cleanup
		}
		return err
	}
	return h.promote(id.Public(), i.Target())
}

// Recover rechecks a potentially committed registration without sending the
// invitation again. When unreachable, both the old and staged key survive.
func (h *Host) Recover(ctx context.Context) error {
	return h.recover(ctx, Target{}, "")
}

// RecoverEntry only promotes a pending identity for the very same relay and
// device address requested by the operator. A pinned negative response means
// the interrupted enrolment never committed or the key was already revoked.
func (h *Host) RecoverEntry(ctx context.Context, input, public string) error {
	i, err := Parse(input, "")
	if err != nil {
		return err
	}
	addr, err := Address(public)
	if err != nil {
		return err
	}
	return h.recover(ctx, i.Target(), addr)
}

func (h *Host) recover(ctx context.Context, want Target, public string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	id, target, err := loadIdentity(h.dir, pendingFile)
	if err != nil {
		return err
	}
	defer id.Close()
	if public != "" && (target != want || id.entry != public) {
		return ErrMismatch
	}
	if err = target.Check(ctx, id); err != nil {
		if public != "" && errors.Is(err, ErrRejected) {
			if discard := h.discard(); discard != nil {
				return discard
			}
		}
		return err
	}
	return h.promote(id.Public(), target)
}

func (h *Host) promote(key HostKey, target Target) error {
	staged, dest, err := loadIdentity(h.dir, pendingFile)
	if err != nil {
		return ErrUnconfirmed
	}
	defer staged.Close()
	if dest != target || staged.Public() != key {
		return ErrUnconfirmed
	}
	if _, err := identityPath(h.dir, identityFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrUnconfirmed
	}
	root, err := os.OpenRoot(h.dir)
	if err != nil {
		return ErrUnconfirmed
	}
	defer root.Close()
	if err = root.Rename(pendingFile, identityFile); err != nil {
		return ErrUnconfirmed
	}
	return nil
}

// Pending reports only the presence of an unresolved registration.
func (h *Host) Pending() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := identityPath(h.dir, pendingFile)
	return err == nil
}

// CancelPending is for an explicit discard. It never revokes or erases the
// existing identity. A remotely accepted key still requires remote revocation.
func (h *Host) CancelPending() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.discard()
}

func (h *Host) discard() error {
	path, err := identityPath(h.dir, pendingFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || os.Remove(path) != nil {
		return ErrPending
	}
	return nil
}

// Check confirms this host's pairing only. Data-plane reachability must be
// tested separately before advertising an external route.
func (h *Host) Check(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	id, target, err := loadIdentity(h.dir, identityFile)
	if err != nil {
		return err
	}
	defer id.Close()
	return target.Check(ctx, id)
}

// Forget erases only this account's two private identity slots. It does not
// change the remote operator's registration or authorize another household.
func (h *Host) Forget() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.discard(); err != nil {
		return err
	}
	path, err := identityPath(h.dir, identityFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || os.Remove(path) != nil {
		return ErrRejected
	}
	return nil
}

package store

import (
	"errors"
	"fmt"

	"lazywolf/internal/auth"
)

// ErrAdminPasswordSet means a first-run setup lost the race: a password
// is already stored, and this call left it unchanged.
var ErrAdminPasswordSet = errors.New("admin password already set")

// The console admin password is kept as an argon2id hash (internal/auth)
// in secrets.dpapi, never in state.json and never as plaintext.

// SetAdminPasswordHash stores a new admin password hash (replacing any
// previous one). secrets.dpapi is written before state.json.
func (s *Store) SetAdminPasswordHash(encoded string) error {
	if err := auth.Check(encoded); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return s.mutate(func(_ *State, v *vault) error {
		v.admin = encoded
		return nil
	})
}

// SetAdminPasswordHashIfUnset stores the hash only when no admin password
// is set yet. If one is already present, it returns ErrAdminPasswordSet
// and writes nothing.
func (s *Store) SetAdminPasswordHashIfUnset(encoded string) error {
	if err := auth.Check(encoded); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return s.mutate(func(_ *State, v *vault) error {
		if v.admin != "" {
			return ErrAdminPasswordSet
		}
		v.admin = encoded
		return nil
	})
}

// AdminPasswordHash returns the stored hash, or "" if no admin password is
// set. The hash must not be logged or sent to clients.
func (s *Store) AdminPasswordHash() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sec.admin
}

// HasAdminPassword reports whether an admin password is set.
func (s *Store) HasAdminPassword() bool { return s.AdminPasswordHash() != "" }

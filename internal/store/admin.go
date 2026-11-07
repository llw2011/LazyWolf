package store

import (
	"fmt"

	"lazywolf/internal/auth"
)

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

// AdminPasswordHash returns the stored hash, or "" if no admin password is
// set. The hash must not be logged or sent to clients.
func (s *Store) AdminPasswordHash() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sec.admin
}

// HasAdminPassword reports whether an admin password is set.
func (s *Store) HasAdminPassword() bool { return s.AdminPasswordHash() != "" }

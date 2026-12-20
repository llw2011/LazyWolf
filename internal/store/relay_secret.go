package store

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// RelayHELLOSecretSize is the LWRP HELLO shared-secret length.
const RelayHELLOSecretSize = 32

// UpdateConsoleSettings applies the connection-mode switch and optional
// relay credential in one validated mutation. Preserve existing relay choices
// on unrelated saves, including older consoles that omit these fields.
func (s *Store) UpdateConsoleSettings(set Settings, secret []byte) error {
	return s.mutate(func(st *State, v *vault) error {
		old := st.Settings
		if set.ConnectPath == "" {
			set.ConnectPath = old.ConnectPath
		} else {
			set.ConnectPath = NormConnectPath(set.ConnectPath)
		}
		if set.RelayMode == "" {
			set.RelayMode = old.RelayMode
			set.RelayListen = old.RelayListen
			set.RelayURL = old.RelayURL
			set.RelaySPKISHA256 = old.RelaySPKISHA256
		}
		if err := set.validate(); err != nil {
			return err
		}
		// The console echoes the current relay settings when switching
		// paths. External relays are administered separately.
		if NormConnectPath(set.ConnectPath) != NormConnectPath(old.ConnectPath) && set.RelayMode != "external" {
			if set.ConnectPath == ConnectPathEnhanced {
				set.RelayMode = "embedded"
				if set.RelayListen == "" {
					set.RelayListen = DefaultRelayListen
				}
			} else {
				set.RelayMode = "off"
				if set.RelayListen == DefaultRelayListen {
					set.RelayListen = ""
				}
			}
		}
		if len(secret) != 0 {
			if len(secret) != RelayHELLOSecretSize {
				return fmt.Errorf("%w: invalid relay secret length", ErrInvalid)
			}
			clear(v.relay)
			v.relay = append([]byte(nil), secret...)
		} else if set.RelayMode == "embedded" && set.RelayListen != "" && len(v.relay) == 0 {
			v.relay = make([]byte, RelayHELLOSecretSize)
			if _, err := rand.Read(v.relay); err != nil {
				return err
			}
		}
		return st.replaceSettings(set)
	})
}

// appendBase64 appends std encoding of p.
func appendBase64(dst, p []byte) []byte {
	n := base64.StdEncoding.EncodedLen(len(p))
	buf := make([]byte, n)
	base64.StdEncoding.Encode(buf, p)
	return append(dst, buf...)
}

// HasRelaySecret reports whether secrets.dpapi holds an LWRP HELLO secret.
func (s *Store) HasRelaySecret() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sec.relay) == RelayHELLOSecretSize
}

// RelaySecret returns a copy of the raw 32-byte HELLO secret.
// The caller must clear it. ErrNotFound when unset.
func (s *Store) RelaySecret() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.sec.relay) != RelayHELLOSecretSize {
		return nil, fmt.Errorf("relay secret: %w", ErrNotFound)
	}
	return append([]byte(nil), s.sec.relay...), nil
}

// SetRelaySecret stores a 32-byte HELLO secret. An empty slice clears it.
func (s *Store) SetRelaySecret(secret []byte) error {
	if len(secret) != 0 && len(secret) != RelayHELLOSecretSize {
		return fmt.Errorf("%w: relay secret must be %d bytes", ErrInvalid, RelayHELLOSecretSize)
	}
	return s.mutate(func(_ *State, v *vault) error {
		clear(v.relay)
		if len(secret) == 0 {
			v.relay = nil
			return nil
		}
		v.relay = append([]byte(nil), secret...)
		return nil
	})
}

// EnsureRelaySecret returns the existing secret or generates one.
// The caller must clear the returned slice.
func (s *Store) EnsureRelaySecret() ([]byte, error) {
	if s.HasRelaySecret() {
		return s.RelaySecret()
	}
	b := make([]byte, RelayHELLOSecretSize)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := s.SetRelaySecret(b); err != nil {
		clear(b)
		return nil, err
	}
	out := append([]byte(nil), b...)
	clear(b)
	return out, nil
}

package store

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"lazywolf/internal/endpoint"
	"lazywolf/internal/keys"
)

// Claims (plan section 5.2/5.3, section 7) are the one-time grants through
// which a pending device receives its full WireGuard config.
//
// Design notes:
//   - Claims live in state.json (schema v4), not in memory: consuming one
//     and activating its device is ONE store mutation (one state.json
//     write under the store lock), so a claim is delivered at most once
//     even under concurrent requests or a crash, and an open link survives
//     a restart within its short lifetime.
//   - Only the SHA-256 of a link token is stored. The token is 32 random
//     bytes, so the hash cannot be inverted or guessed; state.json stays
//     free of anything that grants access. QR claims have no token at all:
//     the admin consumes them through the authenticated API by claim ID.
//   - The device private key never reaches the store: Consume* take only
//     the public key; the caller generates the pair, builds the config and
//     wipes the private key.

// Claim lifetimes.
const (
	DefaultClaimTTLMinutes = 15
	MaxClaimTTLMinutes     = 24 * 60
	// claimHistory is how long a closed claim (used, expired or revoked)
	// stays listed for the audit view before it is pruned.
	claimHistory = 7 * 24 * time.Hour
)

// ClaimKind is how a claim is delivered.
type ClaimKind string

const (
	ClaimLink ClaimKind = "link" // one-time HTTPS link opened on a PC
	ClaimQR   ClaimKind = "qr"   // full config shown as a QR code on the console
)

// ClaimStatus is derived from a claim's timestamps; it is not stored.
type ClaimStatus string

const (
	ClaimOpen    ClaimStatus = "open"
	ClaimUsed    ClaimStatus = "used"
	ClaimExpired ClaimStatus = "expired"
	ClaimRevoked ClaimStatus = "revoked"
)

// Reasons a claim cannot be consumed. Callers must answer clients the
// same way for all of them; they differ only for the log.
var (
	ErrClaimUnknown = errors.New("claim: unknown token or id")
	ErrClaimExpired = errors.New("claim: expired")
	ErrClaimUsed    = errors.New("claim: already used")
	ErrClaimRevoked = errors.New("claim: revoked")
	// ErrBadPublicKey: the device public key offered with a claim is
	// unusable (malformed, all-zero, the server's own key or already used
	// by a device). The claim is not consumed. It also matches ErrInvalid.
	ErrBadPublicKey = fmt.Errorf("%w: device public key", ErrInvalid)
)

// Claim is one one-time delivery of a device config.
type Claim struct {
	ID          string     `json:"id"`
	DeviceID    string     `json:"device_id"`
	Kind        ClaimKind  `json:"kind"`
	TokenHash   string     `json:"token_hash,omitempty"` // hex SHA-256 of the link token (link only)
	CreatedAt   time.Time  `json:"created_at"`
	CreatedFrom string     `json:"created_from,omitempty"` // admin client address
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at,omitempty"`
	UsedFrom    string     `json:"used_from,omitempty"` // address the config was delivered to
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

// Status returns the claim's state at now.
func (c Claim) Status(now time.Time) ClaimStatus {
	switch {
	case c.RevokedAt != nil:
		return ClaimRevoked
	case c.UsedAt != nil:
		return ClaimUsed
	case !now.Before(c.ExpiresAt):
		return ClaimExpired
	}
	return ClaimOpen
}

// HashClaimToken returns the stored form of a link token.
func HashClaimToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Delivery is what a consumed claim yields to build the device config:
// everything is read under the same lock as the consumption. PSK is
// secret: the caller must Zero it.
type Delivery struct {
	Claim           Claim
	Device          Device // now active, with the delivered public key
	Settings        Settings
	ServerPublicKey keys.PublicKey
	PSK             keys.PresharedKey
}

// Claims returns all listed claims (open ones and recent history).
func (s *Store) Claims() []Claim {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.st.Claims)
}

// Claim returns one claim by ID.
func (s *Store) Claim(id string) (Claim, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if i := s.st.claimIndex(id); i >= 0 {
		return s.st.Claims[i], nil
	}
	return Claim{}, fmt.Errorf("claim %q: %w", id, ErrNotFound)
}

// SetClock replaces the clock used for claim times (tests; call before
// any claim operation).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// LinkClaim finds the link claim with this token hash, whatever its
// status (ErrClaimUnknown if none). It changes nothing.
func (s *Store) LinkClaim(tokenHash string) (Claim, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stateUncertain {
		return Claim{}, ErrStateQuarantined
	}
	for _, c := range s.st.Claims {
		if c.Kind == ClaimLink && c.TokenHash != "" && subtle.ConstantTimeCompare([]byte(c.TokenHash), []byte(tokenHash)) == 1 {
			return c, nil
		}
	}
	return Claim{}, ErrClaimUnknown
}

// CreateClaim opens a claim for a pending device, valid for the
// configured claim TTL. tokenHash is HashClaimToken(token) for a link
// claim and "" for a QR claim. Any claim still open for the device is
// revoked: there is at most one way in at a time.
func (s *Store) CreateClaim(deviceID string, kind ClaimKind, tokenHash, from string) (Claim, error) {
	return s.createClaim(deviceID, kind, tokenHash, from, false, nil)
}

// CreateRelayClaim supports a home with no public UDP endpoint. The caller
// must have an active external entry. No local or QR claim uses this path.
func (s *Store) CreateRelayClaim(deviceID, tokenHash, from string) (Claim, error) {
	return s.createClaim(deviceID, ClaimLink, tokenHash, from, true, nil)
}

// CreateClaimAsAgent issues links only. An agent QR encodes a one-time link,
// never a device configuration. The check precedes revoking the previous link.
func (s *Store) CreateClaimAsAgent(deviceID string, kind ClaimKind, tokenHash, from string, relay bool, t AgentToken) (Claim, error) {
	if kind != ClaimLink {
		return Claim{}, ErrInvalid
	}
	return s.createClaim(deviceID, kind, tokenHash, from, relay, &t)
}

func (s *Store) createClaim(deviceID string, kind ClaimKind, tokenHash, from string, relay bool, agent *AgentToken) (Claim, error) {
	var c Claim
	err := s.mutateAuthorized(agent, ScopeInvite, deviceID, "", func(st *State, v *vault) error {
		i := st.deviceIndex(deviceID)
		if i < 0 {
			return fmt.Errorf("device %q: %w", deviceID, ErrNotFound)
		}
		d := st.Devices[i]
		if d.Status != StatusPending {
			return fmt.Errorf("%w: device %q is %s; only a pending device can receive a config (revoke it and add it again to issue a new one)", ErrInvalid, d.Name, d.Status)
		}
		if !st.permitsPurpose(d.Purpose) {
			return ErrPurposeMode
		}
		if s.broken[d.ID] {
			return fmt.Errorf("device %q: %w (revoke it and add it again)", d.Name, ErrInconsistent)
		}
		if relay {
			if NormConnectPath(st.Settings.ConnectPath) != ConnectPathEnhanced || len(v.relay) != RelayHELLOSecretSize {
				return fmt.Errorf("%w: relay unavailable", ErrInvalid)
			}
		} else if st.Settings.Endpoint == "" {
			return fmt.Errorf("%w: set the endpoint first (settings.endpoint: the host:port devices connect to)", ErrInvalid)
		}
		now := s.now().UTC()
		st.pruneClaims(now)
		for j := range st.Claims {
			if st.Claims[j].DeviceID == deviceID && st.Claims[j].Status(now) == ClaimOpen {
				t := now
				st.Claims[j].RevokedAt = &t
			}
		}
		c = Claim{
			ID: newID("clm"), DeviceID: deviceID, Kind: kind, TokenHash: tokenHash,
			CreatedAt: now, CreatedFrom: from,
			ExpiresAt: now.Add(time.Duration(st.Settings.ClaimTTLMinutes) * time.Minute),
		}
		st.Claims = append(st.Claims, c)
		return nil
	})
	if err != nil {
		return Claim{}, committedTargets(err, c.DeviceID, "", c.ID)
	}
	return c, nil
}

// ConsumeLinkClaim consumes the open link claim whose token hashes to
// tokenHash: in one mutation it marks the claim used and activates its
// device with publicKey. Exactly one of any number of concurrent calls
// for the same claim succeeds.
func (s *Store) ConsumeLinkClaim(tokenHash, publicKey, from string) (Delivery, error) {
	return s.consumeLink(tokenHash, publicKey, from, nil)
}

// ConsumeRelayClaim returns the device relay secret from the same snapshot
// as the PSK. The caller clears both after preparing the client-key reply.
func (s *Store) ConsumeRelayClaim(tokenHash, publicKey, from string) (Delivery, []byte, error) {
	var secret []byte
	dl, err := s.consumeLink(tokenHash, publicKey, from, &secret)
	if err != nil {
		clear(secret)
		return Delivery{}, nil, err
	}
	return dl, secret, nil
}

func (s *Store) consumeLink(tokenHash, publicKey, from string, relay *[]byte) (Delivery, error) {
	want := []byte(tokenHash)
	return s.consume(func(c Claim) bool {
		return c.Kind == ClaimLink && subtle.ConstantTimeCompare([]byte(c.TokenHash), want) == 1
	}, ClaimLink, publicKey, from, relay)
}

// ConsumeQRClaim is ConsumeLinkClaim for a QR claim, found by ID (the
// caller is the authenticated admin).
func (s *Store) ConsumeQRClaim(id, publicKey, from string) (Delivery, error) {
	return s.consume(func(c Claim) bool { return c.ID == id }, ClaimQR, publicKey, from, nil)
}

func (s *Store) consume(find func(Claim) bool, kind ClaimKind, publicKey, from string, relay *[]byte) (Delivery, error) {
	var dl Delivery
	err := s.mutate(func(st *State, v *vault) error {
		now := s.now().UTC()
		j := slices.IndexFunc(st.Claims, find)
		if j < 0 {
			return ErrClaimUnknown
		}
		c := &st.Claims[j]
		if c.Kind != kind {
			return fmt.Errorf("%w: claim %s is a %s claim, not %s", ErrInvalid, c.ID, c.Kind, kind)
		}
		i := st.deviceIndex(c.DeviceID)
		d := &st.Devices[i] // validate guarantees the device exists
		switch c.Status(now) {
		case ClaimUsed:
			return fmt.Errorf("%w: claim %s for device %q", ErrClaimUsed, c.ID, d.Name)
		case ClaimExpired:
			return fmt.Errorf("%w: claim %s for device %q", ErrClaimExpired, c.ID, d.Name)
		case ClaimRevoked:
			return fmt.Errorf("%w: claim %s for device %q", ErrClaimRevoked, c.ID, d.Name)
		}
		if d.Status != StatusPending { // unreachable: revoking a device revokes its claims
			return fmt.Errorf("%w: claim %s: device %q is %s", ErrClaimRevoked, c.ID, d.Name, d.Status)
		}
		if !st.permitsPurpose(d.Purpose) {
			return ErrPurposeMode
		}
		if s.broken[d.ID] {
			return fmt.Errorf("device %q: %w (revoke it and add it again)", d.Name, ErrInconsistent)
		}
		if relay != nil {
			if NormConnectPath(st.Settings.ConnectPath) != ConnectPathEnhanced || len(v.relay) != RelayHELLOSecretSize {
				return fmt.Errorf("%w: relay unavailable", ErrInvalid)
			}
			*relay = slices.Clone(v.relay)
		} else if st.Settings.Endpoint == "" {
			return fmt.Errorf("%w: no endpoint is set (settings.endpoint)", ErrInvalid)
		}
		psk, ok := v.psks[d.ID]
		if !ok {
			return fmt.Errorf("device %q: %w", d.Name, ErrInconsistent)
		}
		pub, err := checkDeviceKey(st, publicKey)
		if err != nil {
			return err
		}
		spub, err := keys.ParsePublicKey(st.ServerPublicKey)
		if err != nil {
			return fmt.Errorf("%w: server public key", ErrInvalid)
		}
		d.PublicKey, d.Status = pub.String(), StatusActive
		t := now
		c.UsedAt, c.UsedFrom = &t, from
		dl = Delivery{Claim: *c, Device: *d, Settings: st.Settings, ServerPublicKey: spub, PSK: psk}
		return nil
	})
	if err != nil {
		dl.PSK.Zero()
		return Delivery{}, committedTargets(err, dl.Device.ID, "", dl.Claim.ID)
	}
	return dl, nil
}

// RevokeClaim closes an open claim. Revoking a closed claim that was not
// used is a no-op; a used claim cannot be revoked (revoke the device).
func (s *Store) RevokeClaim(id string) (Claim, error) {
	var c Claim
	err := s.mutate(func(st *State, _ *vault) error {
		j := st.claimIndex(id)
		if j < 0 {
			return fmt.Errorf("claim %q: %w", id, ErrNotFound)
		}
		now := s.now().UTC()
		switch st.Claims[j].Status(now) {
		case ClaimUsed:
			return fmt.Errorf("%w: claim %s was already used; revoke the device instead", ErrInvalid, id)
		case ClaimOpen:
			t := now
			st.Claims[j].RevokedAt = &t
		}
		c = st.Claims[j]
		return nil
	})
	return c, committedTargets(err, c.DeviceID, "", c.ID)
}

// revokeOpenClaims closes every open claim of a device (on revoke).
func (st *State) revokeOpenClaims(deviceID string, now time.Time) {
	for j := range st.Claims {
		if st.Claims[j].DeviceID == deviceID && st.Claims[j].Status(now) == ClaimOpen {
			t := now
			st.Claims[j].RevokedAt = &t
		}
	}
}

// pruneClaims drops claims closed (or expired) longer than claimHistory.
func (st *State) pruneClaims(now time.Time) {
	st.Claims = slices.DeleteFunc(st.Claims, func(c Claim) bool {
		end := c.ExpiresAt
		if c.UsedAt != nil {
			end = *c.UsedAt
		} else if c.RevokedAt != nil && c.RevokedAt.Before(end) {
			end = *c.RevokedAt
		}
		return c.Status(now) != ClaimOpen && now.Sub(end) > claimHistory
	})
}

func (st *State) claimIndex(id string) int {
	return slices.IndexFunc(st.Claims, func(c Claim) bool { return c.ID == id })
}

// OpenClaims counts the claims still usable at now.
func OpenClaims(claims []Claim, now time.Time) int {
	n := 0
	for _, c := range claims {
		if c.Status(now) == ClaimOpen {
			n++
		}
	}
	return n
}

func validTokenHash(h string) bool {
	if len(h) != sha256.Size*2 {
		return false
	}
	for _, r := range h {
		if !('0' <= r && r <= '9' || 'a' <= r && r <= 'f') {
			return false
		}
	}
	return true
}

func validAddrNote(s string) bool {
	return len(s) <= 64 && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) })
}

func (st *State) validateClaims(devIDs map[string]bool) error {
	ids := map[string]bool{}
	hashes := map[string]bool{}
	for _, c := range st.Claims {
		if c.ID == "" || ids[c.ID] {
			return fmt.Errorf("%w: duplicate or empty claim id %q", ErrInvalid, c.ID)
		}
		ids[c.ID] = true
		if !devIDs[c.DeviceID] {
			return fmt.Errorf("%w: claim %s references unknown device %q", ErrInvalid, c.ID, c.DeviceID)
		}
		switch c.Kind {
		case ClaimLink:
			if !validTokenHash(c.TokenHash) || hashes[c.TokenHash] {
				return fmt.Errorf("%w: link claim %s needs a unique token hash (hex SHA-256)", ErrInvalid, c.ID)
			}
			hashes[c.TokenHash] = true
		case ClaimQR:
			if c.TokenHash != "" {
				return fmt.Errorf("%w: QR claim %s must not have a token", ErrInvalid, c.ID)
			}
		default:
			return fmt.Errorf("%w: claim %s has unknown kind %q", ErrInvalid, c.ID, c.Kind)
		}
		if c.CreatedAt.IsZero() || !c.ExpiresAt.After(c.CreatedAt) {
			return fmt.Errorf("%w: claim %s has invalid times", ErrInvalid, c.ID)
		}
		if c.UsedAt != nil && c.RevokedAt != nil {
			return fmt.Errorf("%w: claim %s is both used and revoked", ErrInvalid, c.ID)
		}
		if (c.UsedFrom != "") && c.UsedAt == nil {
			return fmt.Errorf("%w: claim %s has used_from but no used_at", ErrInvalid, c.ID)
		}
		if !validAddrNote(c.UsedFrom) || !validAddrNote(c.CreatedFrom) {
			return fmt.Errorf("%w: claim %s has an invalid address note", ErrInvalid, c.ID)
		}
	}
	return nil
}

// ValidateEndpoint checks a client Endpoint value: "host:port" with a DNS
// name or IP address (IPv6 in brackets) and a port 1-65535 (endpoint.Valid,
// the rule the client and the Android binding share).
func ValidateEndpoint(ep string) error {
	if !endpoint.Valid(ep) {
		return fmt.Errorf("%w: endpoint %q must be host:port (a DNS name or IP address, IPv6 in brackets, port 1-65535)", ErrInvalid, ep)
	}
	return nil
}

// checkDeviceKey checks a public key offered for a new device: a
// canonical 32-byte WireGuard key, not all-zero, not the server's key and
// not the key of any device (revoked devices keep theirs, and deleted
// ones leave it in their tombstone, so a key is never reused). validate enforces the last two as well; checking here
// gives a clear error. Messages name no other device.
func checkDeviceKey(st *State, publicKey string) (keys.PublicKey, error) {
	pub, err := keys.ParsePublicKey(publicKey)
	if err != nil {
		return keys.PublicKey{}, fmt.Errorf("%w is not a canonical base64 32-byte WireGuard key", ErrBadPublicKey)
	}
	if pub.IsZero() {
		return keys.PublicKey{}, fmt.Errorf("%w is all zero", ErrBadPublicKey)
	}
	s := pub.String()
	if s == st.ServerPublicKey {
		return keys.PublicKey{}, fmt.Errorf("%w is the server's own key", ErrBadPublicKey)
	}
	for i := range st.Devices {
		if st.Devices[i].PublicKey == s {
			return keys.PublicKey{}, fmt.Errorf("%w is already used by another device", ErrBadPublicKey)
		}
	}
	for i := range st.DeletedDevices {
		if st.DeletedDevices[i].PublicKey == s {
			return keys.PublicKey{}, fmt.Errorf("%w belonged to a deleted device and is never reused", ErrBadPublicKey)
		}
	}
	return pub, nil
}

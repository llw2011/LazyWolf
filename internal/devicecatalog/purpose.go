package devicecatalog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

const (
	PurposeHeader = "X-LazyWolf-Purpose"
	PurposePath   = "/api/device/purpose"
	PurposeHome   = "home"
	PurposeOffice = "office"
	PurposeLegacy = "legacy"

	// The server advertises this capability on the authenticated purpose
	// response. Older servers must never receive a purpose bearer on the
	// catalog WebSocket endpoint.
	PurposeWatchHeaderValue = "watch"
	maxPurposeReply         = 4096
)

type PurposeRequest struct {
	ID        string    `json:"id"`
	Target    string    `json:"target"`
	ExpiresAt time.Time `json:"expires_at"`
}

type PurposeState struct {
	Purpose   string          `json:"purpose"`
	CanOffice bool            `json:"can_office"`
	Request   *PurposeRequest `json:"purpose_request,omitempty"`
	Result    string          `json:"result,omitempty"`
}

func ValidTarget(p string) bool  { return p == PurposeHome || p == PurposeOffice }
func validPurpose(p string) bool { return ValidTarget(p) || p == PurposeLegacy }

func (s PurposeState) Valid() bool {
	if !validPurpose(s.Purpose) {
		return false
	}
	if r := s.Request; r != nil {
		return s.Result == "" && validID(r.ID, "req_") && ValidTarget(r.Target) && r.Target != s.Purpose && !r.ExpiresAt.IsZero() && (r.Target != PurposeOffice || s.CanOffice)
	}
	switch s.Result {
	case "", "approved", "rejected", "cancelled", "expired":
		return true
	}
	return false
}

// A catalog or updater bearer must never authorize a write.
func DerivePurposeToken(psk keys.PresharedKey, server keys.PublicKey, id string) ([32]byte, error) {
	defer psk.Zero()
	return deriveBearer(psk, server, id, "lazywolf/device-purpose/v1\x00")
}

type Source struct {
	origin, prefix, id string
	pin                tlspin.Pin
	token              [32]byte
	watch              bool
	// Retry signals that a new network event makes another stream attempt
	// worthwhile after a failed connection. Nil ends the watch on failure.
	Retry <-chan struct{}
}

func (s *Source) Clear() { clear(s.token[:]) }

func NewPurposeSource(origin, prefix, id, spki string, server keys.PublicKey, psk keys.PresharedKey) (Source, error) {
	defer psk.Zero()
	return newDeviceSource(origin, prefix, id, spki, server, psk, DerivePurposeToken)
}

// NewPurposeSourceWithToken builds a purpose source from an already derived
// device token, so a long-lived subscriber never retains the device PSK.
func NewPurposeSourceWithToken(origin, prefix, id, spki string, token [32]byte) (Source, error) {
	if token == [32]byte{} {
		return Source{}, ErrUnsupported
	}
	pin, err := tlspin.Parse(spki)
	if err != nil || pin.IsZero() || ValidateOrigin(origin) != nil {
		return Source{}, ErrUnsupported
	}
	prefix, err = CanonicalAPIPrefix(prefix)
	if err != nil {
		return Source{}, ErrUnsupported
	}
	return Source{origin: origin, prefix: prefix, id: id, pin: pin, token: token}, nil
}

func newDeviceSource(origin, prefix, id, spki string, server keys.PublicKey, psk keys.PresharedKey, derive func(keys.PresharedKey, keys.PublicKey, string) ([32]byte, error)) (Source, error) {
	defer psk.Zero()
	pin, err := tlspin.Parse(spki)
	if err != nil || pin.IsZero() || ValidateOrigin(origin) != nil {
		return Source{}, ErrUnsupported
	}
	prefix, err = CanonicalAPIPrefix(prefix)
	if err != nil {
		return Source{}, ErrUnsupported
	}
	token, err := derive(psk, server, id)
	if err != nil {
		return Source{}, err
	}
	defer clear(token[:])
	return Source{origin: origin, prefix: prefix, id: id, pin: pin, token: token}, nil
}

type PurposeChange struct {
	Target   string `json:"target,omitempty"`
	CancelID string `json:"cancel_id,omitempty"`
}

func (c PurposeChange) Valid() bool {
	return c.CancelID == "" && ValidTarget(c.Target) || c.Target == "" && validID(c.CancelID, "req_")
}

func FetchPurpose(ctx context.Context, src Source) (PurposeState, error) {
	defer src.Clear()
	return src.do(ctx, http.MethodGet, nil)
}

func ChangePurpose(ctx context.Context, src Source, target, cancelID string) (PurposeState, error) {
	defer src.Clear()
	change := PurposeChange{target, cancelID}
	if !change.Valid() {
		return PurposeState{}, ErrReply
	}
	body, err := json.Marshal(change)
	if err != nil {
		return PurposeState{}, ErrReply
	}
	return src.do(ctx, http.MethodPost, body)
}

func (s *Source) do(ctx context.Context, method string, body []byte) (PurposeState, error) {
	return requestDeviceState(ctx, s, method, body, PurposePath, PurposeWatchHeaderValue, maxPurposeReply, decodePurpose)
}

// Purpose changes and application sharing use different bearers but the same
// pinned transport. Discover an alternate mount with a read, never by replaying a write.
func requestDeviceState[T any](ctx context.Context, s *Source, method string, body []byte, path, watch string, limit int64, decode func([]byte) (T, error)) (T, error) {
	var empty T
	if s.token == [32]byte{} {
		return empty, ErrAuth
	}
	hc, err := tlspin.HTTPClient(s.pin, tlspin.HTTPOptions{Timeout: Timeout, MaxHeaderBytes: 16 << 10})
	if err != nil {
		return empty, ErrUnavailable
	}
	defer hc.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	prefixes := []string{s.prefix}
	if s.prefix == "" {
		if method == http.MethodPost {
			// Only a read may discover the compatibility mount. Never retry a
			// mutation against another path on the basis of its response.
			if _, err := requestDeviceState(ctx, s, http.MethodGet, nil, path, watch, limit, decode); err != nil {
				return empty, err
			}
			prefixes[0] = s.prefix
		} else {
			prefixes = append(prefixes, PublicAPIPrefix)
		}
	}
	for i, prefix := range prefixes {
		req, err := http.NewRequestWithContext(ctx, method, s.origin+prefix+path, bytes.NewReader(body))
		if err != nil {
			return empty, ErrUnsupported
		}
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(s.token[:]))
		req.Header.Set(DeviceHeader, s.id)
		req.Header.Set("Accept", "application/json")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := hc.Do(req)
		req.Header.Del("Authorization")
		if err != nil {
			if errors.Is(err, tlspin.ErrMismatch) {
				return empty, tlspin.ErrMismatch
			}
			if ctx.Err() != nil {
				return empty, ctx.Err()
			}
			return empty, ErrUnavailable
		}
		if resp.StatusCode == 404 && i+1 < len(prefixes) {
			resp.Body.Close()
			continue
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case 200:
		case 401:
			// Servers predating purpose support route unknown bearers through
			// the agent API. Do not label a valid enrollment as revoked.
			var legacy struct {
				Code string `json:"error"`
			}
			b, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
			if err == nil && len(b) <= 1024 && json.Unmarshal(b, &legacy) == nil && legacy.Code == "invalid_token" {
				return empty, ErrUnsupported
			}
			return empty, ErrAuth
		case 403:
			return empty, ErrAuth
		case 404, 405:
			return empty, ErrUnsupported
		case 409:
			if path == SharePath {
				return empty, ErrShareConflict
			}
			return empty, ErrUnavailable
		case 400:
			if path == SharePath {
				return empty, ErrShareInvalid
			}
			return empty, ErrUnavailable
		case 429:
			return empty, ErrThrottled
		default:
			return empty, ErrUnavailable
		}
		if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" || resp.ContentLength > limit {
			return empty, ErrReply
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return empty, ErrReply
		}
		state, err := decode(b)
		if err != nil {
			return empty, ErrReply
		}
		s.prefix = prefix
		capability := resp.Header.Values(PurposeHeader)
		s.watch = len(capability) == 1 && capability[0] == watch
		return state, nil
	}
	return empty, ErrUnsupported
}

func decodePurpose(b []byte) (PurposeState, error) {
	if len(b) > maxPurposeReply {
		return PurposeState{}, ErrReply
	}
	var state PurposeState
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&state) != nil || dec.Decode(new(any)) != io.EOF || !state.Valid() {
		return PurposeState{}, ErrReply
	}
	return state, nil
}

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Ladder is the M2-minimum path helper: it only knows how to force or
// apply the TLS relay tier. Full UDP discover / punch / step-down is M3.
type Ladder struct {
	// RelayTLS is the host:port of the relay TLS listener (no scheme).
	RelayTLS string
	// Force, when PathForceRelayTLS, makes Prepare return the TLS endpoint
	// immediately without trying direct paths.
	Force string
}

// Prepared is the first endpoint string to apply after Prepare.
type Prepared struct {
	Endpoint string // host:port or relay-tls://host:port
	Path     string // direct / relay-udp / relay-tls
}

// Prepare returns the endpoint to apply first. M2: with Force=relay-tls
// returns relay-tls://…; otherwise returns ("", nil) so the caller keeps
// its normal endpoint list.
func (l *Ladder) Prepare(ctx context.Context) (Prepared, error) {
	_ = ctx
	if err := ValidatePathForce(l.Force); err != nil {
		return Prepared{}, err
	}
	switch l.Force {
	case PathForceRelayTLS:
		if l.RelayTLS == "" {
			return Prepared{}, errors.New("tunnel: path-force=relay-tls needs a relay TLS address")
		}
		ep := l.RelayTLS
		if !IsRelayTLSEndpoint(ep) {
			ep = "relay-tls://" + strings.TrimPrefix(ep, "relay://")
		}
		return Prepared{Endpoint: ep, Path: PathForceRelayTLS}, nil
	case PathForceDirect, PathForceRelayUDP, "":
		return Prepared{}, nil
	default:
		return Prepared{}, fmt.Errorf("tunnel: unsupported path-force %q", l.Force)
	}
}

// FailureStep is the M3 hook. M2 only handles the TLS step when Force is
// empty and RelayTLS is set: step >= 2 yields relay-tls. Returns ok=false
// to leave the existing backoff alone.
func (l *Ladder) FailureStep(step int) (Prepared, bool) {
	if l.Force != "" {
		return Prepared{}, false
	}
	if l.RelayTLS == "" {
		return Prepared{}, false
	}
	// M2: only the TLS tier (zero-based FailureStep 2).
	if step < 2 {
		return Prepared{}, false
	}
	ep := l.RelayTLS
	if !IsRelayTLSEndpoint(ep) {
		ep = "relay-tls://" + strings.TrimPrefix(ep, "relay://")
	}
	return Prepared{Endpoint: ep, Path: PathForceRelayTLS}, true
}

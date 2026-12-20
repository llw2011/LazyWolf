package tunnel

import (
	"errors"
	"strings"
)

// Path force values for acceptance (--path-force).
const (
	PathForceDirect   = "direct"
	PathForceRelayUDP = "relay-udp"
	PathForceRelayTLS = "relay-tls"
)

// ValidatePathForce accepts empty or one of the known force values.
func ValidatePathForce(v string) error {
	switch v {
	case "", PathForceDirect, PathForceRelayUDP, PathForceRelayTLS:
		return nil
	default:
		return errors.New("tunnel: path-force must be direct, relay-udp or relay-tls")
	}
}

// IsRelayTLSEndpoint reports whether ep is a relay-tls:// marker endpoint.
func IsRelayTLSEndpoint(ep string) bool {
	return strings.HasPrefix(ep, "relay-tls://")
}

// IsRelayEndpoint reports whether ep is a relay:// coordination endpoint.
func IsRelayEndpoint(ep string) bool {
	return strings.HasPrefix(ep, "relay://")
}

// RelayTLSRaw returns the host:port inside a relay-tls:// endpoint.
func RelayTLSRaw(ep string) string {
	return strings.TrimPrefix(ep, "relay-tls://")
}

package client

import (
	"encoding/hex"
	"fmt"

	"lazywolf/internal/relay"
	"lazywolf/internal/tlspin"
)

// RelayDialFromFlags builds a RelayDial from CLI hex/addr flags.
// relaySecretHex is 64 hex digits. The caller zeroes Secret.
func RelayDialFromFlags(addr, spkiHex, secretHex string) (RelayDial, error) {
	if addr == "" {
		return RelayDial{}, fmt.Errorf("client: -relay host:port is required for relay-tls")
	}
	pin, err := tlspin.Parse(spkiHex)
	if err != nil {
		return RelayDial{}, fmt.Errorf("client: -relay-spki: %w", err)
	}
	raw, err := hex.DecodeString(secretHex)
	if err != nil || len(raw) != relay.SecretSize {
		return RelayDial{}, fmt.Errorf("client: -relay-secret must be %d hex bytes", relay.SecretSize)
	}
	return RelayDial{Addr: addr, Pin: pin, Secret: raw}, nil
}

package client

import (
	"lazywolf/internal/claimclient"
	"lazywolf/internal/tlspin"
)

// Claim input: see claimclient.ResolveInput, shared
// with the Android binding (lwmobile.ResolveClaimInput, lwmobile.Claim).

// ErrPinConflict reports a -tls-spki-sha256 that differs from the pin
// inside a claim code. Neither is chosen silently.
var ErrPinConflict = claimclient.ErrPinConflict

// ErrBadPinFlag reports a -tls-spki-sha256 given with a claim code that
// is not a pin at all (with a link that is ErrNoPin, as before).
var ErrBadPinFlag = claimclient.ErrBadPinFlag

// IsClaimURI reports whether s (after trimming spaces) is meant as a
// lazywolf: claim code rather than an https link.
func IsClaimURI(s string) bool { return claimclient.IsClaimURI(s) }

// ResolveClaimInput returns the one-time link and the pin for Claim
// (claimclient.ResolveInput). No error repeats the input.
func ResolveClaimInput(input, pinText string) (link string, pin tlspin.Pin, err error) {
	return claimclient.ResolveInput(input, pinText)
}

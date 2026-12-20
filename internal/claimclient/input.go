package claimclient

import (
	"errors"
	"fmt"
	"strings"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/tlspin"
)

// Claim input. A claim starts from either
//
//   - a one-time link https://host[:port]/claim/<token> plus the console
//     pin given separately (-tls-spki-sha256), or
//   - the lazywolf://claim?v=1&u=<link>&spki=<pin> code from the console's
//     QR (internal/claimuri), which carries both: its spki is the pin.
//
// ResolveInput is plain Go with string arguments and no I/O: the phone
// (lwmobile.ResolveClaimInput and lwmobile.Claim) and 'lazywolf client
// claim' read a claim code with the same parser and the same pin rule. No
// error repeats the input (it holds the token).

// ErrPinConflict reports a -tls-spki-sha256 that differs from the pin
// inside a claim code. Neither is chosen silently.
var ErrPinConflict = errors.New("client: claim: the -tls-spki-sha256 pin does not match the pin inside the lazywolf://claim code")

// ErrBadPinFlag reports a -tls-spki-sha256 given with a claim code that
// is not a pin at all (with a link that is ErrNoPin, as before).
var ErrBadPinFlag = errors.New("client: claim: the -tls-spki-sha256 value is not a valid pin")

// claimURIScheme is matched without regard to case, so a code typed or
// pasted in another case is read (and refused) as a code, never as a link.
const claimURIScheme = "lazywolf:"

// IsClaimURI reports whether s (after trimming spaces) is meant as a
// lazywolf: claim code rather than an https link.
func IsClaimURI(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) >= len(claimURIScheme) && strings.EqualFold(s[:len(claimURIScheme)], claimURIScheme)
}

// ResolveInput returns the one-time link and the pin for a claim. input
// is a link or a claim code; pinText is the -tls-spki-sha256 text. For a
// link pinText is required (ParsePin). For a claim code the pin is its
// spki; pinText may be empty, and if given it must be a pin (else
// ErrBadPinFlag) and the same one (any case, else ErrPinConflict). The
// code's lazywolf://claim? prefix may be in any ASCII case
// (claimuri.Parse); its query may not.
func ResolveInput(input, pinText string) (link string, pin tlspin.Pin, err error) {
	s := strings.TrimSpace(input)
	if !IsClaimURI(s) {
		pin, err := ParsePin(pinText)
		if err != nil {
			return "", tlspin.Pin{}, err
		}
		return s, pin, nil
	}
	c, err := claimuri.Parse(s)
	if err != nil {
		return "", tlspin.Pin{}, fmt.Errorf("%w: claim code: %w", ErrClaim, err)
	}
	pin, err = tlspin.Parse(c.SPKI)
	if err != nil || pin.IsZero() { // claimuri.Parse already refuses both
		return "", tlspin.Pin{}, fmt.Errorf("%w: claim code: bad spki", ErrClaim)
	}
	if strings.TrimSpace(pinText) != "" {
		given, err := tlspin.Parse(pinText)
		if err == nil && given.IsZero() {
			err = errors.New("all zero")
		}
		if err != nil {
			return "", tlspin.Pin{}, fmt.Errorf("%w (%v): leave the flag out, the lazywolf://claim code carries the pin", ErrBadPinFlag, err)
		}
		if given != pin {
			return "", tlspin.Pin{}, fmt.Errorf("%w (code %s, flag %s): leave the flag out, or take both from the console again", ErrPinConflict, pin, given)
		}
	}
	return c.URL, pin, nil
}

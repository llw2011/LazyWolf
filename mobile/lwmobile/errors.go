package lwmobile

import (
	"errors"
	"fmt"
	"strings"
)

// Error codes. Every error this package returns, and every non-empty
// "error" field of Status, starts with "lwmobile[<code>]: ". The codes are
// stable API; the text after them is for people and may change. Kotlin
// matches the code (ErrorCode(e.message), or the status "error_code"
// field), never the English text.
const (
	CodeRunning            = "running"           // Start: a tunnel is already started; call Stop first
	CodeFD                 = "fd"                // Start: no TUN file descriptor
	CodePriv               = "priv"              // Start, Claim: the private key is not 32 bytes, or all zero
	CodePSK                = "psk"               // Start: the preshared key is not empty or 32 bytes, or all zero; Claim: pskOut is not 32 bytes
	CodePSKMismatch        = "psk_mismatch"      // Start: the profile's preshared_key flag and the given key disagree
	CodeProfile            = "profile"           // Start, ValidateProfile: the profile JSON is invalid
	CodeName               = "name"              // Claim: the profile name is invalid
	CodeLoop               = "loop"              // Start, status failed: every endpoint is inside 10.66.66.0/24 or 10.66.67.0/24
	CodeNoEndpoint         = "no_endpoint"       // status waiting_network: no endpoint resolved yet; retried on the next NetworkChanged
	CodeTUN                = "tun"               // status failed: the TUN file descriptor could not be used
	CodeStart              = "start"             // status failed: the tunnel core did not start
	CodeStartNetwork       = "start_network"     // status failed: temporary network error opening UDP; TUN consumed
	CodeEndpoint           = "endpoint"          // status running: the core reports an endpoint problem (it keeps retrying by itself)
	CodeNetwork            = "network"           // NetworkChanged: the argument is not a comma separated list of IP addresses
	CodeClaimInput         = "claim_input"       // ResolveClaimInput, Claim: not a usable claim link, claim code or pin; nothing was sent
	CodePinConflict        = "pin_conflict"      // ResolveClaimInput, Claim: the pin given differs from the pin inside the claim code
	CodePinMismatch        = "pin_mismatch"      // Claim: the console's TLS key does not match the pin; nothing was sent, the link is unused
	CodeClaim              = "claim"             // Claim: generic refusal; use the more specific recovery codes when present
	CodeClaimReply         = "claim_reply"       // Claim: the console accepted the device but its reply is unusable; the admin must revoke it
	CodeClaimUnavailable   = "claim_unavailable" // Claim: GET failed or POST was not sent; this attempt did not consume the link
	CodeClaimUncertain     = "claim_uncertain"   // Claim: POST may have reached the console; do not retry automatically
	CodeClaimGone          = "claim_gone"        // Claim: invalid, expired or already-used link (HTTP 404)
	CodeClaimThrottled     = "claim_throttled"   // Claim: rate limited (HTTP 429); retry later
	CodeClaimOldServer     = "claim_old_server"  // Claim: the console lacks client-key claims; the link was not consumed
	CodeCatalogUnsupported = "catalog_unsupported"
	CodeCatalogAuth        = "catalog_auth"
	CodeDeviceDenied       = "device_unauthorized" // pinned catalog explicitly refused this device
	CodeCatalogUnavailable = "catalog_unavailable"
	CodeCatalogReply       = "catalog_reply"
	CodeCatalogThrottled   = "catalog_throttled"
)

const codePrefix = "lwmobile["

// codeError is every error this package returns.
type codeError struct {
	code, msg string
	err       error
}

func (e *codeError) Error() string { return codePrefix + e.code + "]: " + e.msg }
func (e *codeError) Unwrap() error { return e.err }

func newErr(code, msg string) error { return &codeError{code: code, msg: msg} }

// errorf is fmt.Errorf under a code (%w keeps working for errors.Is).
func errorf(code, format string, a ...any) error {
	err := fmt.Errorf(format, a...)
	return &codeError{code: code, msg: err.Error(), err: err}
}

// withCode puts err under code unless it already has one.
func withCode(code string, err error) error {
	var ce *codeError
	if err == nil || errors.As(err, &ce) {
		return err
	}
	return &codeError{code: code, msg: err.Error(), err: err}
}

// recode moves err to another code, keeping its text.
func recode(code string, err error) error {
	var ce *codeError
	if errors.As(err, &ce) {
		return &codeError{code: code, msg: ce.msg, err: ce.err}
	}
	return withCode(code, err)
}

// codeOf is the code of err ("" if it has none).
func codeOf(err error) string {
	var ce *codeError
	if errors.As(err, &ce) {
		return ce.code
	}
	return ""
}

// ErrorCode returns the code of an lwmobile error message, "" if it has
// none. Kotlin passes the exception message (or the status "error").
func ErrorCode(message string) string {
	rest, ok := strings.CutPrefix(message, codePrefix)
	if !ok {
		return ""
	}
	i := strings.Index(rest, "]: ")
	if i <= 0 {
		return ""
	}
	return rest[:i]
}

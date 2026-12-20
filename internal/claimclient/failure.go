package claimclient

import "errors"

// FailureKind is machine-readable claim recovery information. It supplements
// the existing human error text and ErrClaim chain; callers must not infer a
// consumed one-time link by matching English messages.
type FailureKind uint8

const (
	FailureNone      FailureKind = iota // no more specific recovery information
	FailureUnused                       // this attempt did not consume the link (GET or before sending POST)
	FailureUncertain                    // the POST may have consumed the link; do not retry automatically
	FailureGone                         // the server says the link is invalid, expired or used (404)
	FailureThrottled                    // the server refused the request before claiming (429)
	FailureOldServer                    // GET succeeded, but client-key claims are not supported
	FailureReply                        // HTTP 200 accepted the device, but the delivered reply is unusable
)

type failure struct {
	kind FailureKind
	err  error
}

func (e *failure) Error() string { return e.err.Error() }
func (e *failure) Unwrap() error { return e.err }

func classified(kind FailureKind, err error) error {
	if err == nil {
		return nil
	}
	return &failure{kind: kind, err: err}
}

// FailureOf returns the outermost recovery classification, including through
// token-redaction wrappers. FailureNone means the caller should show a generic
// refusal and must not assume that an automatic retry is safe.
func FailureOf(err error) FailureKind {
	var f *failure
	if errors.As(err, &f) {
		return f.kind
	}
	return FailureNone
}

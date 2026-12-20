package claimuri

import "strings"

// A claim link or claim code pasted where something else was expected
// (a command, a flag value, a profile name, a pin...) must not be repeated
// in the error: it holds a one-time token, and stderr ends up in terminal
// scrollback, logs and screenshots. Messages for such input say what it
// looks like and what was expected, never the input itself.

// LooksLikeClaim reports input that may be a pasted claim link or claim
// code: it contains "://", "/claim/", its escaped form "%2Fclaim%2F", or
// "lazywolf:" (any ASCII case). For a value that is itself a URL (the
// console -url) use LooksLikeClaimLink. Known non-claim schemes such as
// relay:// are excluded so claim replies can list relay endpoints.
func LooksLikeClaim(s string) bool {
	if isRelayEndpointScheme(s) {
		return false
	}
	return strings.Contains(s, "://") || LooksLikeClaimLink(s)
}

func isRelayEndpointScheme(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(l, "relay://") || strings.HasPrefix(l, "relay-tls://")
}

// LooksLikeClaimLink is LooksLikeClaim without the "://" rule: a claim
// link path, its escaped form, or the lazywolf: scheme (any ASCII case).
func LooksLikeClaimLink(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "/claim/") || strings.Contains(l, "%2fclaim%2f") || strings.Contains(l, "lazywolf:")
}

// NotA is the fixed message for claim-like input where what was expected
// ("a pin", "a profile name"). It never includes the input.
func NotA(what string) string {
	return "this looks like a claim link or claim code, not " + what + " (not repeated here: it may hold a one-time token)"
}

package devicecatalog

import "strings"

// PublicAPIPrefix is the well-known mount point of a published console
// (the HTTPS front door that proxies /<prefix>/api/ to the process /api/).
// It is a path prefix, never a host, and is the only non-empty value a
// claim receipt or profile may store. Direct clients of the console listen
// port keep using Path at the origin root.
const PublicAPIPrefix = "/lazywolf"

// CanonicalAPIPrefix accepts the empty root, the well-known public mount,
// or the equivalent "/lazywolf/api", and returns "" or PublicAPIPrefix.
// Any other value is rejected so a receipt cannot point credentials at an
// arbitrary path.
func CanonicalAPIPrefix(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "/" {
		return "", nil
	}
	s = strings.TrimRight(s, "/")
	switch s {
	case PublicAPIPrefix, PublicAPIPrefix + "/api":
		return PublicAPIPrefix, nil
	default:
		return "", ErrUnsupported
	}
}

// CatalogPath is the catalog request path for a canonical API prefix.
// An unknown prefix is treated as the root Path so a typo cannot change
// the request target; callers that persist a prefix should have already
// run CanonicalAPIPrefix.
func CatalogPath(apiPrefix string) string {
	prefix, err := CanonicalAPIPrefix(apiPrefix)
	if err != nil || prefix == "" {
		return Path
	}
	return prefix + Path
}

// AdvertisedAPIPrefix is the prefix a claim receipt should carry when the
// client reached a published front-door port that is not the console
// process listen port. Ports are compared only as numbers; no host name
// is inspected or stored.
func AdvertisedAPIPrefix(clientFacingPort, consoleListenPort uint16) string {
	if consoleListenPort != 0 && clientFacingPort != 0 && clientFacingPort != consoleListenPort {
		return PublicAPIPrefix
	}
	return ""
}

// PunchReportPath is the punch-endpoint report path for a canonical API prefix.
func PunchReportPath(apiPrefix string) string {
	prefix, err := CanonicalAPIPrefix(apiPrefix)
	if err != nil || prefix == "" {
		return PunchPath
	}
	return prefix + PunchPath
}

// Package hostsetup installs the local home host and supplies the official
// desktop update fallback. Its fixed origin is independent of invitations,
// relays, update catalogs and local machine settings.
package hostsetup

import (
	"crypto/sha256"
	"encoding/hex"
)

// The official desktop build supplies this exact URL via -X. Generic builds
// contain no URL. Pin the full signed bootstrap bytes, not just a filename,
// TLS origin or version. Advance all pins together after publishing a setup.
var officialURL string

const (
	SetupURLSHA256 = "7d511f8edaf9c604142e7aa98a9f8b77c05fb185f245a7c9e3f6b5186bada3f4"
	Filename       = "LazyWolf-Setup-Host-0.1.69.exe"
	imageSHA256    = "fe96990d29ef041f19e458262fd7b4809353bf06283e55fc0452364e22dcfb6f"
	imageSize      = 13093496
)

func IsOfficialURL(raw string) bool {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:]) == SetupURLSHA256
}

func CanDownload() bool { return IsOfficialURL(officialURL) }

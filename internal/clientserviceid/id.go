// Package clientserviceid identifies the single user profile managed by
// the Windows client service without importing either client runtime.
package clientserviceid

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
)

// ID is the on-disk profile.id format. Never expose the user's data path
// or profile name in the shared installation directory.
func ID(data, name string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(data)) + "\x00" + strings.ToLower(name)))
	return hex.EncodeToString(sum[:])
}

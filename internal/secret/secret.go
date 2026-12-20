// Package secret encrypts small blobs at rest.
//
// On Windows it uses DPAPI (CryptProtectData / CryptUnprotectData from
// crypt32.dll via the standard syscall package) with CRYPTPROTECT_UI_FORBIDDEN
// and a per-label optional entropy, so a blob made for one label cannot be
// opened as another. Protect seals for the current user (client profiles).
// ProtectMachine seals with CRYPTPROTECT_LOCAL_MACHINE so a LocalSystem
// service can open server secrets. Unprotect decrypts either scope.
// On other platforms there is no implementation: Protect, ProtectMachine and
// Unprotect return ErrUnsupported and LazyWolf refuses to store secrets.
//
// Known limitation: DPAPI protects against other non-admin accounts and
// against copying the files to another machine; an administrator can still
// decrypt. Machine-scope blobs can be opened by any process on this computer.
package secret

import "errors"

// ErrUnsupported is returned on platforms without an implementation.
var ErrUnsupported = errors.New("secret: encryption at rest is only implemented on Windows (DPAPI); refusing to store secrets unencrypted")

// Scheme describes current-user DPAPI protection (client profiles).
func Scheme() string { return scheme }

// SchemeMachine describes local-machine DPAPI protection (server data for a
// LocalSystem service).
func SchemeMachine() string { return schemeMachine }

// Supported reports whether Protect/Unprotect work on this platform.
func Supported() bool { return supported }

// Protect encrypts plain for the current Windows user. label names the blob
// (DPAPI description and, prefixed, optional entropy) and must be passed
// again to Unprotect. plain is not modified; the caller should clear it
// after use. Use ProtectMachine for server secrets that a LocalSystem
// service must open.
func Protect(plain []byte, label string) ([]byte, error) {
	return protect(plain, label, false)
}

// ProtectMachine encrypts plain with DPAPI local-machine scope so any
// process on this computer (including LocalSystem) can decrypt it with
// Unprotect. Same label rules as Protect.
func ProtectMachine(plain []byte, label string) ([]byte, error) {
	return protect(plain, label, true)
}

// Unprotect decrypts a blob made by Protect or ProtectMachine with the
// same label. The caller owns the returned plaintext and must clear it
// after use.
func Unprotect(blob []byte, label string) ([]byte, error) { return unprotect(blob, label) }

func entropy(label string) []byte { return []byte("LazyWolf/secret/v1/" + label) }

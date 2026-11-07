// Package secret encrypts small blobs at rest for the current user.
//
// On Windows it uses DPAPI (CryptProtectData / CryptUnprotectData from
// crypt32.dll via the standard syscall package) in current-user scope with
// CRYPTPROTECT_UI_FORBIDDEN and a per-label optional entropy, so a blob made
// for one label cannot be opened as another. On other platforms there is
// no implementation: Protect and Unprotect return ErrUnsupported and
// LazyWolf refuses to store secrets.
//
// Known limitation: current-user DPAPI protects against other non-admin
// accounts and against copying the files to another machine or account,
// but an administrator can impersonate the user and decrypt.
package secret

import "errors"

// ErrUnsupported is returned on platforms without an implementation.
var ErrUnsupported = errors.New("secret: encryption at rest is only implemented on Windows (DPAPI); refusing to store secrets unencrypted")

// Scheme describes the protection used on this platform, for doctor.
func Scheme() string { return scheme }

// Supported reports whether Protect/Unprotect work on this platform.
func Supported() bool { return supported }

// Protect encrypts plain for the current user. label names the blob (used
// as the DPAPI description and, prefixed, as optional entropy) and must be
// passed again to Unprotect. plain is not modified; the caller should clear
// it after use.
func Protect(plain []byte, label string) ([]byte, error) { return protect(plain, label) }

// Unprotect decrypts a blob made by Protect with the same label. The
// caller owns the returned plaintext and must clear it after use.
func Unprotect(blob []byte, label string) ([]byte, error) { return unprotect(blob, label) }

func entropy(label string) []byte { return []byte("LazyWolf/secret/v1/" + label) }

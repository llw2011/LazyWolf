// Package tlspin is the console TLS pin: the SHA-256 of the certificate's
// SubjectPublicKeyInfo (SPKI), shared by the server, which shows it, and
// the client, which checks it when claiming over HTTPS.
//
// The pin covers the public key, not the certificate: the console keeps
// its private key when it renews the certificate (new SANs, expiry), so
// the pin survives a renewal while the certificate fingerprint does not.
//
// Canonical text form: 64 lowercase hex digits, no separators, e.g.
//
//	92e40f715740eaf667249300d395e643f47209765e9e9e87e3d9055ef3e4bd36
//
// Parse also accepts upper case and the colon-separated form
// ("92:E4:0F:..."). The value equals
//
//	openssl x509 -in cert.pem -pubkey -noout |
//	  openssl pkey -pubin -outform DER | openssl dgst -sha256
//
// Pins are public: they may be logged and shown freely.
//
// Session resumption: crypto/tls does not call VerifyPeerCertificate on a
// resumed session (the certificate was checked when the session was
// first made), so a cached session would skip a pin check done there. A
// client must therefore not set ClientSessionCache, and should also set
// VerifyConnection(pin), which runs on every handshake, resumed or not,
// and checks ConnectionState.PeerCertificates[0]. Use both: Verify
// rejects a wrong key before the client sends anything on a full
// handshake; VerifyConnection is the check that cannot be skipped.
package tlspin

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"lazywolf/internal/claimuri"
)

// Pin is the SHA-256 of a DER SubjectPublicKeyInfo.
type Pin [32]byte

// Of returns the pin of a parsed certificate.
func Of(cert *x509.Certificate) Pin { return sha256.Sum256(cert.RawSubjectPublicKeyInfo) }

// FromDER returns the pin of a DER certificate.
func FromDER(der []byte) (Pin, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Pin{}, fmt.Errorf("tlspin: %w", err)
	}
	return Of(cert), nil
}

// String is the canonical form: 64 lowercase hex digits.
func (p Pin) String() string { return hex.EncodeToString(p[:]) }

// IsZero reports an unset pin.
func (p Pin) IsZero() bool { return p == Pin{} }

// Parse reads a pin in the canonical form, in upper case, or
// colon-separated in pairs ("ab:cd:..."). Surrounding spaces are ignored.
// Its errors give a fixed reason and never repeat the input: a pin flag
// may hold a pasted claim link or lazywolf://claim code, and its one-time
// token must not reach stderr or a log.
func Parse(s string) (Pin, error) {
	s = strings.TrimSpace(s)
	if claimuri.LooksLikeClaim(s) {
		return Pin{}, errors.New("tlspin: this is a claim link or claim code, not a pin")
	}
	h := s
	if strings.Contains(s, ":") {
		if len(s) != 3*len(Pin{})-1 {
			return Pin{}, errNotPin("want 32 colon-separated hex pairs")
		}
		var b strings.Builder
		for i := 0; i < len(s); i += 3 {
			if i+2 < len(s) && s[i+2] != ':' {
				return Pin{}, errNotPin("want 32 colon-separated hex pairs")
			}
			b.WriteString(s[i : i+2])
		}
		h = b.String()
	}
	if len(h) != 2*len(Pin{}) {
		return Pin{}, errNotPin("want 64 hex digits (SHA-256 of the SubjectPublicKeyInfo)")
	}
	var p Pin
	if _, err := hex.Decode(p[:], []byte(h)); err != nil {
		return Pin{}, errNotPin("not hex digits")
	}
	return p, nil
}

// errNotPin is a Parse error: a fixed reason, never the input.
func errNotPin(why string) error { return errors.New("tlspin: not a pin: " + why) }

// ErrMismatch is wrapped by the error Verify returns for a different key.
var ErrMismatch = errors.New("console TLS key does not match the pin")

// Verify returns a tls.Config.VerifyPeerCertificate function that accepts
// the connection only if the leaf certificate's SPKI matches want. It is
// meant for InsecureSkipVerify: the pin replaces chain and name checks
// (the console certificate is self-signed). The error names both pins.
func Verify(want Pin) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("tlspin: the server sent no certificate")
		}
		got, err := FromDER(rawCerts[0])
		if err != nil {
			return err
		}
		return check(want, got)
	}
}

// VerifyConnection returns a tls.Config.VerifyConnection function with
// the same check on the leaf certificate. Unlike VerifyPeerCertificate it
// also runs on resumed sessions (see the package comment).
func VerifyConnection(want Pin) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("tlspin: the server sent no certificate")
		}
		return check(want, Of(cs.PeerCertificates[0]))
	}
}

func check(want, got Pin) error {
	if got != want {
		return fmt.Errorf("%w: expected %s, got %s", ErrMismatch, want, got)
	}
	return nil
}

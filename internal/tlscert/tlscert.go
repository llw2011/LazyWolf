// Package tlscert provides the console's self-signed TLS certificate for
// -allow-lan (plan section 5.2: LAN claim links must not travel in plain
// HTTP).
//
// Files in the data directory:
//
//	console-tls.crt        the certificate (PEM, public)
//	console-tls.key.dpapi  its ECDSA P-256 private key, PKCS#8 DER sealed
//	                       with DPAPI (internal/secret, local machine,
//	                       entropy label "console-tls-key")
//
// The key gets its own sealed file rather than a field in secrets.dpapi:
// it has an independent lifecycle (deletable at any time) and is worth
// far less than the WireGuard and admin secrets: losing it only changes
// the pins clients see, while a damaged secrets.dpapi stops the server.
// Keeping it apart means a certificate rotation never rewrites
// secrets.dpapi and needs no schema change there.
//
// Renewal rule: Ensure keeps the pair while it decrypts, matches, covers
// every required host name/IP and has more than RenewBefore left.
// Otherwise it issues a new certificate (new fingerprint, logged by the
// caller) but on the SAME key whenever the stored key still decrypts and
// is a P-256 key, so the SPKI pin (internal/tlspin) that clients check
// survives SAN changes and expiry. A new key is generated only when:
//
//   - the key file does not exist; or
//   - it exists but this Windows account cannot decrypt it (DPAPI is per
//     account: LazyWolf started as another user or as a service), or it
//     does not hold a P-256 key. The file is first renamed, never
//     overwritten, to console-tls.key.bak-YYYYMMDD-HHMMSS (local time;
//     "-2", "-3", ... if that name exists), so the real key survives a
//     start under the wrong account: stop LazyWolf, rename the backup
//     back to console-tls.key.dpapi and start under the right account,
//     and Ensure re-issues a certificate on it (old pin back).
//
// Any other failure to read the key file (access denied, I/O error) is
// returned and nothing is changed. The certificate is not backed up: it
// is public, its fingerprint and pin are in the log, and restoring the
// key alone brings the pin back. To force a new key (new pin), stop
// LazyWolf and delete both files.
package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"lazywolf/internal/secret"
	"lazywolf/internal/tlspin"
)

// File names in the data directory.
const (
	CertFile = "console-tls.crt"
	KeyFile  = "console-tls.key.dpapi"
	keyLabel = "console-tls-key"
)

// Lifetimes. 397 days is the longest validity current browsers accept
// for a server certificate, even a self-signed one users pin by
// fingerprint.
const (
	Validity    = 397 * 24 * time.Hour
	RenewBefore = 30 * 24 * time.Hour
)

// seal and unseal are variables only so tests on platforms without DPAPI
// can substitute a stand-in.
var (
	seal     = secret.ProtectMachine
	unseal   = secret.Unprotect
	readFile = os.ReadFile // for the key file; tests inject read errors
)

// Result is the certificate to serve.
type Result struct {
	Cert        tls.Certificate
	Fingerprint string     // SHA-256 of the DER certificate, "AB:CD:..."
	Pin         tlspin.Pin // SHA-256 of its SubjectPublicKeyInfo
	NotAfter    time.Time
	Generated   bool       // a new certificate was written
	NewKey      bool       // ... with a new key (new pin); false: renewed on the stored key
	Reason      string     // why it was (re)generated
	Previous    string     // when Generated: fingerprint of the replaced certificate, "" if there was none or it was unreadable
	PreviousPin tlspin.Pin // when Generated: pin of the replaced certificate, zero if none or unreadable
	KeyProblem  string     // when NewKey replaced an unusable key file: why it was unusable
	KeyBackup   string     // ... and the path it was renamed to
}

// Key file errors. A missing key file also matches fs.ErrNotExist.
var (
	ErrKeyUnusable = errors.New("unusable key file") // exists, but cannot be decrypted or holds no P-256 key
	ErrKeyMismatch = errors.New("the key does not match the certificate")
)

// KeyBackupPrefix starts the name an unusable key file is renamed to.
const KeyBackupPrefix = "console-tls.key.bak-"

type keyError struct {
	msg  string
	kind error
}

func (e *keyError) Error() string { return e.msg }
func (e *keyError) Unwrap() error { return e.kind }

// Fingerprint formats the SHA-256 fingerprint of a DER certificate the
// way browsers display it.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// SANs splits host or host:port entries (as console.AllowedHosts returns)
// into DNS names and IP addresses for the certificate. Link-local
// addresses are left out: they are not reachable by name in a browser
// and change with the interface.
func SANs(hosts []string) (names []string, ips []netip.Addr) {
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		h = strings.Trim(h, "[]")
		if h == "" {
			continue
		}
		if a, err := netip.ParseAddr(h); err == nil {
			a = a.WithZone("").Unmap()
			if !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !slices.Contains(ips, a) {
				ips = append(ips, a)
			}
			continue
		}
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if !slices.Contains(names, h) {
			names = append(names, h)
		}
	}
	return names, ips
}

// Ensure loads the certificate in dir, or generates a new one when it is
// missing, unusable, about to expire or does not cover hosts.
func Ensure(dir string, hosts []string, now time.Time) (Result, error) {
	names, ips := SANs(hosts)
	r, reason := load(dir, names, ips, now)
	if reason == "" {
		return r, nil
	}
	var prev string
	var prevPin tlspin.Pin
	if old, err := readCert(dir); err == nil {
		prev, prevPin = Fingerprint(old.Raw), tlspin.Of(old)
	}
	// Keep the key whenever it is usable, even if it does not match the
	// certificate (a crash between the two writes): the key is what the
	// pin covers.
	key, err := readKey(dir)
	var problem, backup string
	switch {
	case err == nil, errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, ErrKeyUnusable):
		problem = err.Error()
		if backup, err = backupKey(dir, now); err != nil {
			return Result{}, err
		}
	default:
		return Result{}, fmt.Errorf("tlscert: %w; not replacing it (it may hold the key clients pin): fix its access, or stop LazyWolf and delete it to make a new key", err)
	}
	r, err = generate(dir, names, ips, now, key)
	if err != nil {
		return Result{}, err
	}
	r.Generated, r.Reason, r.Previous, r.PreviousPin = true, reason, prev, prevPin
	r.KeyProblem, r.KeyBackup = problem, backup
	return r, nil
}

// backupKey renames the unusable key file to KeyBackupPrefix + the local
// time, with "-2", "-3", ... when that name is taken; an existing backup
// is never replaced.
func backupKey(dir string, now time.Time) (string, error) {
	from := filepath.Join(dir, KeyFile)
	base := KeyBackupPrefix + now.Local().Format("20060102-150405")
	for i := 1; i <= 100; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		to := filepath.Join(dir, name)
		err := renameNoReplace(from, to)
		if err == nil {
			return to, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("tlscert: set aside the unusable %s as %s: %w", KeyFile, name, err)
		}
	}
	return "", fmt.Errorf("tlscert: set aside the unusable %s: too many backups named %s*", KeyFile, base)
}

// load returns the stored pair, or why it cannot be used.
func load(dir string, names []string, ips []netip.Addr, now time.Time) (Result, string) {
	cert, err := readCert(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return Result{}, "no certificate yet"
	} else if err != nil {
		return Result{}, err.Error()
	}
	key, err := readKey(dir)
	if err != nil {
		return Result{}, err.Error()
	}
	switch {
	case !key.PublicKey.Equal(cert.PublicKey):
		return Result{}, "the key does not match the certificate"
	case now.Before(cert.NotBefore):
		return Result{}, "the certificate is not valid yet (clock change?)"
	case cert.NotAfter.Sub(now) < RenewBefore:
		return Result{}, "the certificate expires within 30 days"
	}
	for _, n := range names {
		if !slices.ContainsFunc(cert.DNSNames, func(d string) bool { return strings.EqualFold(d, n) }) {
			return Result{}, fmt.Sprintf("the certificate does not cover host name %q", n)
		}
	}
	for _, a := range ips {
		if !slices.ContainsFunc(cert.IPAddresses, func(ip net.IP) bool { return ip.Equal(net.IP(a.AsSlice())) }) {
			return Result{}, fmt.Sprintf("the certificate does not cover address %s", a)
		}
	}
	return Result{
		Cert:        tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert},
		Fingerprint: Fingerprint(cert.Raw),
		Pin:         tlspin.Of(cert),
		NotAfter:    cert.NotAfter,
	}, ""
}

func readCert(dir string) (*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("cannot read %s: %v", CertFile, err)
	}
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", CertFile)
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid certificate", CertFile)
	}
	return cert, nil
}

func readKey(dir string) (*ecdsa.PrivateKey, error) {
	blob, err := readFile(filepath.Join(dir, KeyFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, &keyError{KeyFile + " is missing", fs.ErrNotExist}
		}
		return nil, fmt.Errorf("cannot read %s: %w", KeyFile, err)
	}
	der, err := unseal(blob, keyLabel)
	if err != nil {
		return nil, &keyError{KeyFile + " cannot be decrypted by this Windows account", ErrKeyUnusable}
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, &keyError{KeyFile + " does not hold a valid key", ErrKeyUnusable}
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, &keyError{KeyFile + " does not hold an ECDSA P-256 key", ErrKeyUnusable}
	}
	return ek, nil
}

// generate issues a certificate for key, or for a new key when key is nil
// (then the key file is written too).
func generate(dir string, names []string, ips []netip.Addr, now time.Time, key *ecdsa.PrivateKey) (Result, error) {
	newKey := key == nil
	if newKey {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return Result{}, fmt.Errorf("tlscert: generate key: %w", err)
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return Result{}, fmt.Errorf("tlscert: serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "LazyWolf console", Organization: []string{"LazyWolf (self-signed)"}},
		NotBefore:             now.Add(-time.Hour).UTC(),
		NotAfter:              now.Add(Validity).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              names,
	}
	for _, a := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(a.AsSlice()))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return Result{}, fmt.Errorf("tlscert: create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Result{}, fmt.Errorf("tlscert: %w", err)
	}
	if newKey {
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return Result{}, fmt.Errorf("tlscert: encode key: %w", err)
		}
		blob, err := seal(keyDER, keyLabel)
		clear(keyDER)
		if err != nil {
			return Result{}, fmt.Errorf("tlscert: protect the key: %w", err)
		}
		// Key first: a crash between the two writes leaves a mismatched
		// pair, which the next Ensure re-issues on that (new) key.
		if err := writeFile(dir, KeyFile, blob); err != nil {
			return Result{}, err
		}
	}
	if err := writeFile(dir, CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return Result{}, err
	}
	return Result{
		Cert:        tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert},
		Fingerprint: Fingerprint(der),
		Pin:         tlspin.Of(cert),
		NotAfter:    cert.NotAfter,
		NewKey:      newKey,
	}, nil
}

// writeFile replaces dir/name atomically (temp file + rename).
func writeFile(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return fmt.Errorf("tlscert: write %s: %w", name, err)
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, name))
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("tlscert: write %s: %w", name, err)
	}
	return nil
}

// Info describes the stored certificate for doctor (read-only).
type Info struct {
	Present     bool
	Err         error // certificate unreadable
	Fingerprint string
	Pin         tlspin.Pin // SPKI SHA-256 of the certificate
	NotAfter    time.Time
	DNSNames    []string
	IPs         []net.IP
	KeyErr      error // key missing (fs.ErrNotExist), unusable (ErrKeyUnusable), unreadable, or ErrKeyMismatch
}

// Inspect reads the certificate without changing anything.
func Inspect(dir string) Info {
	cert, err := readCert(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return Info{}
	}
	if err != nil {
		return Info{Present: true, Err: err}
	}
	in := Info{Present: true, Fingerprint: Fingerprint(cert.Raw), Pin: tlspin.Of(cert), NotAfter: cert.NotAfter, DNSNames: cert.DNSNames, IPs: cert.IPAddresses}
	if key, err := readKey(dir); err != nil {
		in.KeyErr = err
	} else if !key.PublicKey.Equal(cert.PublicKey) {
		in.KeyErr = ErrKeyMismatch
	}
	return in
}

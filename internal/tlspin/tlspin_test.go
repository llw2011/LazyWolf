package tlspin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// vectorPEM is a self-signed P-256 certificate made with OpenSSL (its key
// was discarded). vectorPin was computed by OpenSSL, independently of Go:
//
//	openssl x509 -in c.pem -pubkey -noout > pub.pem
//	openssl pkey -pubin -in pub.pem -outform DER | openssl dgst -sha256
const vectorPEM = `-----BEGIN CERTIFICATE-----
MIIBoDCCAUegAwIBAgIUdWTcuxxKKObrxJU973Sx1FpkTukwCgYIKoZIzj0EAwIw
JjEkMCIGA1UEAwwbTGF6eVdvbGYgdGxzcGluIHRlc3QgdmVjdG9yMB4XDTI2MTAy
NTAzMzEzM1oXDTM2MTAyMjAzMzEzM1owJjEkMCIGA1UEAwwbTGF6eVdvbGYgdGxz
cGluIHRlc3QgdmVjdG9yMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEix2iAfl+
gT4zvMI008ZjIR45BC8s3kEGFxkhBRMHObnZiPebYAVJVVvxO7nJF4Sqr9Jo+XkU
lwtlXcKPUuaSlqNTMFEwHQYDVR0OBBYEFAdbVfzKTg7HncOhZps+fYrwA/jLMB8G
A1UdIwQYMBaAFAdbVfzKTg7HncOhZps+fYrwA/jLMA8GA1UdEwEB/wQFMAMBAf8w
CgYIKoZIzj0EAwIDRwAwRAIgeSIVJoHjX9WDSPJ38iAJ30jtQlbBUCwXy/ASaHkJ
o1UCIHX917CE9uEVbEJTG+iHYoy8OewSwqh53KOWj597OS3R
-----END CERTIFICATE-----
`

const vectorPin = "92e40f715740eaf667249300d395e643f47209765e9e9e87e3d9055ef3e4bd36"

func vectorDER(t *testing.T) []byte {
	b, _ := pem.Decode([]byte(vectorPEM))
	if b == nil {
		t.Fatal("bad vector PEM")
	}
	return b.Bytes
}

// spkiByHand extracts the SubjectPublicKeyInfo with encoding/asn1 alone
// (RFC 5280 field order), not crypto/x509.
func spkiByHand(t *testing.T, der []byte) []byte {
	var cert struct {
		TBS    asn1.RawValue
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		t.Fatal(err)
	}
	rest := cert.TBS.Bytes
	var fields []asn1.RawValue
	for len(rest) > 0 {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			t.Fatal(err)
		}
		fields = append(fields, f)
	}
	// [0] version (explicit, optional), serial, signature, issuer, validity, subject, spki
	i := 6
	if fields[0].Class != asn1.ClassContextSpecific {
		i = 5
	}
	return fields[i].FullBytes
}

func TestKnownVector(t *testing.T) {
	der := vectorDER(t)
	p, err := FromDER(der)
	if err != nil || p.String() != vectorPin {
		t.Fatalf("FromDER %s %v, want %s", p, err, vectorPin)
	}
	if hand := sha256.Sum256(spkiByHand(t, der)); Pin(hand) != p {
		t.Fatalf("by hand %x", hand)
	}
}

func TestOfMatchesHandParse(t *testing.T) {
	for range 3 {
		cert, _ := newCert(t, nil)
		if hand := sha256.Sum256(spkiByHand(t, cert.Raw)); Pin(hand) != Of(cert) {
			t.Fatal("Of differs from the hand-parsed SPKI")
		}
	}
}

func TestParse(t *testing.T) {
	want, _ := Parse(vectorPin)
	if want.String() != vectorPin || want.IsZero() {
		t.Fatalf("canonical round trip %s", want)
	}
	colon := make([]string, 0, 32)
	for i := 0; i < 64; i += 2 {
		colon = append(colon, vectorPin[i:i+2])
	}
	for _, s := range []string{
		strings.ToUpper(vectorPin),
		" " + vectorPin + "\n",
		strings.Join(colon, ":"),
		strings.ToUpper(strings.Join(colon, ":")),
	} {
		if p, err := Parse(s); err != nil || p != want {
			t.Errorf("Parse(%q) = %s, %v", s, p, err)
		}
	}
	for _, s := range []string{
		"", vectorPin[:62], vectorPin + "00", "zz" + vectorPin[2:],
		strings.Join(colon, ":") + ":", strings.Join(colon[:31], ":"),
		strings.Join(colon, "-"), vectorPin[:2] + ":" + vectorPin[2:],
		strings.Replace(strings.Join(colon, ":"), ":", "", 1) + "0", // shifted separators
		"sha256/" + vectorPin,
	} {
		if p, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) accepted: %s", s, p)
		}
	}
}

// A pasted claim link or claim code is refused with a fixed reason that
// repeats neither the input nor its token.
func TestParseNoEcho(t *testing.T) {
	tok := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde"
	link := "https://192.168.210.188:7660/claim/" + tok
	code := "lazywolf://claim?v=1&u=https%3A%2F%2F192.168.210.188%3A7660%2Fclaim%2F" + tok + "&spki=" + vectorPin
	for _, c := range []struct{ in, why string }{
		{link, "this is a claim link or claim code, not a pin"},
		{code, "this is a claim link or claim code, not a pin"},
		{"  " + strings.ToUpper(code[:9]) + code[9:], "this is a claim link or claim code, not a pin"},
		{tok, "not a pin: want 64 hex digits"},
		{tok[:43] + "xxxxxxxxxxxxxxxxxxxxx", "not a pin: not hex digits"}, // 64 characters
		{"zz" + vectorPin[2:], "not a pin: not hex digits"},
		{strings.Repeat("aa:", 31) + "zz", "not a pin: not hex digits"},
		{"ab:cd", "not a pin: want 32 colon-separated hex pairs"},
	} {
		_, err := Parse(c.in)
		if err == nil || !strings.Contains(err.Error(), "tlspin: "+c.why) {
			t.Errorf("Parse(%.20q...): %v", c.in, err)
			continue
		}
		if msg := err.Error(); strings.Contains(msg, tok) || strings.Contains(msg, tok[:12]) || strings.Contains(msg, strings.TrimSpace(c.in)) || strings.Contains(msg, "192.168") {
			t.Errorf("error repeats the input: %v", err)
		}
	}
}

// A real handshake: the right pin connects, a wrong one fails naming both.
func TestVerifyHandshake(t *testing.T) {
	cert, key := newCert(t, nil)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "ok")
			c.Close()
		}
	}()
	dial := func(p Pin) error {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: Verify(p)})
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(Of(cert)); err != nil {
		t.Fatal(err)
	}
	wrong, _ := Parse(vectorPin)
	err = dial(wrong)
	if !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "expected "+vectorPin+", got "+Of(cert).String()) {
		t.Fatalf("wrong pin: %v", err)
	}
	if err := Verify(wrong)(nil, nil); err == nil {
		t.Fatal("no certificate accepted")
	}
}

// A renewed certificate (new serial, names, dates) on the same key keeps
// the pin.
func TestSameKeyNewCertSamePin(t *testing.T) {
	c1, key := newCert(t, nil)
	c2, _ := newCert(t, key)
	if c1.SerialNumber.Cmp(c2.SerialNumber) == 0 || Of(c1) != Of(c2) {
		t.Fatal("pin changed with the certificate")
	}
	c3, _ := newCert(t, nil)
	if Of(c3) == Of(c1) {
		t.Fatal("new key, same pin")
	}
}

func newCert(t *testing.T, key *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// VerifyPeerCertificate is skipped on a resumed session; VerifyConnection
// is not. The server keeps one key, so only the pin given differs.
func TestVerifyConnectionResumed(t *testing.T) {
	cert, key := newCert(t, nil)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "ok")
			c.Close()
		}
	}()
	right := Of(cert)
	wrong, _ := Parse(vectorPin)
	cache := tls.NewLRUClientSessionCache(4)
	dial := func(cfg *tls.Config) (resumed bool, err error) {
		cfg.InsecureSkipVerify, cfg.ClientSessionCache = true, cache
		c, err := tls.Dial("tcp", ln.Addr().String(), cfg)
		if err != nil {
			return false, err
		}
		defer c.Close()
		io.ReadAll(c) // reads the TLS 1.3 session ticket
		return c.ConnectionState().DidResume, nil
	}
	// Full handshake, both checks pass, session cached.
	if r, err := dial(&tls.Config{VerifyPeerCertificate: Verify(right), VerifyConnection: VerifyConnection(right)}); err != nil || r {
		t.Fatalf("first: resumed=%v err=%v", r, err)
	}
	// Resumed: the wrong pin in VerifyPeerCertificate alone goes unnoticed.
	if r, err := dial(&tls.Config{VerifyPeerCertificate: Verify(wrong)}); err != nil || !r {
		t.Fatalf("VerifyPeerCertificate on a resumed session: resumed=%v err=%v (expected to be skipped)", r, err)
	}
	if r, err := dial(&tls.Config{VerifyConnection: VerifyConnection(right)}); err != nil || !r {
		t.Fatalf("right pin resumed: resumed=%v err=%v", r, err)
	}
	// Resumed: VerifyConnection still catches the wrong pin.
	var resumed bool
	cfg := &tls.Config{VerifyPeerCertificate: Verify(wrong), VerifyConnection: func(cs tls.ConnectionState) error {
		resumed = cs.DidResume
		return VerifyConnection(wrong)(cs)
	}}
	_, err = dial(cfg)
	if !resumed || !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "expected "+vectorPin+", got "+right.String()) {
		t.Fatalf("VerifyConnection on a resumed session: resumed=%v err=%v", resumed, err)
	}
	if err := VerifyConnection(right)(tls.ConnectionState{}); err == nil {
		t.Fatal("no certificate accepted")
	}
}

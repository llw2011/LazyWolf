//go:build windows

package desktopsetup

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"time"

	"golang.org/x/crypto/cryptobyte"
	der "golang.org/x/crypto/cryptobyte/asn1"
)

// Match scripts/verify-local-image.ps1's offline local-publisher policy for
// older desktop installations. Never import a root or trust an arbitrary
// self-signed certificate. The caller must compare the verified signer to
// the one on the desktop image bundled in this very installer.
func publisher(image []byte) []byte {
	if len(image) < 512 || string(image[:2]) != "MZ" {
		return nil
	}
	word := func(i int) int { return int(binary.LittleEndian.Uint16(image[i:])) }
	dword := func(i int) int { return int(binary.LittleEndian.Uint32(image[i:])) }
	pe := dword(60)
	if pe < 64 || pe > len(image)-264 || pe%4 != 0 || dword(pe) != 0x4550 ||
		word(pe+4) != 0x8664 || word(pe+20) != 240 || word(pe+24) != 0x20b {
		return nil
	}
	opt := pe + 24
	check, security := opt+64, opt+144
	count, end := word(pe+6), dword(opt+60)
	table, size := dword(security), dword(security+4)
	if dword(opt+108) != 16 || count < 1 || count > 96 || end < opt+240+40*count || end > table ||
		size < 16 || size > 1<<20 || table != len(image)-size || table%8 != 0 || size%8 != 0 ||
		dword(table) != size || word(table+4) != 0x200 || word(table+6) != 2 {
		return nil
	}
	for i := range count {
		at := opt + 240 + 40*i
		n := dword(at + 16)
		if n != 0 && (dword(at+20) != end || n > table-end) {
			return nil
		}
		end += n
	}
	if end != table {
		return nil
	}
	var sum uint64
	for i := 0; i < len(image); i += 2 {
		if i != check && i != check+2 {
			sum += uint64(word(i))
		}
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	if dword(check) != int(sum)+len(image) {
		return nil
	}
	// PE excludes the checksum, the certificate directory and its table.
	h := sha256.New()
	h.Write(image[:check])
	h.Write(image[check+4 : security])
	h.Write(image[security+8 : table])
	return verifyEnvelope(image[table+8:], h.Sum(nil))
}

const (
	explicit0 = der.Tag(0xa0)
	sha256OID = "2.16.840.1.101.3.4.2.1"
	spcOID    = "1.3.6.1.4.1.311.2.1.4"
)

func readOID(s *cryptobyte.String, oid string) bool {
	var v asn1.ObjectIdentifier
	return s.ReadASN1ObjectIdentifier(&v) && v.String() == oid
}

func algorithm(s *cryptobyte.String, oid string) bool {
	var a, null cryptobyte.String
	return s.ReadASN1(&a, der.SEQUENCE) && readOID(&a, oid) &&
		(a.Empty() || a.ReadASN1(&null, der.NULL) && null.Empty() && a.Empty())
}

func verifyEnvelope(block, hash []byte) []byte {
	raw := cryptobyte.String(block)
	var info, outer, data, hashes, content, spc, value, certificates, signers, signer cryptobyte.String
	var v int
	if !raw.ReadASN1(&info, der.SEQUENCE) || len(raw) > 7 || len(bytes.Trim(raw, "\x00")) != 0 ||
		!readOID(&info, "1.2.840.113549.1.7.2") || !info.ReadASN1(&outer, explicit0) || !info.Empty() ||
		!outer.ReadASN1(&data, der.SEQUENCE) || !outer.Empty() || !data.ReadASN1Integer(&v) || v != 1 ||
		!data.ReadASN1(&hashes, der.SET) || !algorithm(&hashes, sha256OID) || !hashes.Empty() ||
		!data.ReadASN1(&content, der.SEQUENCE) || !readOID(&content, spcOID) ||
		!content.ReadASN1(&spc, explicit0) || !content.Empty() || !spc.ReadASN1(&value, der.SEQUENCE) || !spc.Empty() ||
		!data.ReadASN1(&certificates, explicit0) || !data.ReadASN1(&signers, der.SET) || !data.Empty() ||
		!signers.ReadASN1(&signer, der.SEQUENCE) || !signers.Empty() {
		return nil
	}
	// Authenticode uses PKCS #7 content octets, without the SEQUENCE tag
	// or length. The signature authenticates their digest in signedAttrs.
	contentDigest := sha256.Sum256(value)
	var file, opt, digest, expected cryptobyte.String
	if !value.ReadASN1(&file, der.SEQUENCE) || !readOID(&file, "1.3.6.1.4.1.311.2.1.15") ||
		!file.Empty() && !file.ReadASN1(&opt, der.SEQUENCE) || !file.Empty() ||
		!value.ReadASN1(&digest, der.SEQUENCE) || !value.Empty() || !algorithm(&digest, sha256OID) ||
		!digest.ReadASN1(&expected, der.OCTET_STRING) || !digest.Empty() || !bytes.Equal(expected, hash) {
		return nil
	}
	cert, err := x509.ParseCertificate(certificates)
	now := time.Now()
	if err != nil || cert.IsCA || !bytes.Equal(cert.RawSubject, cert.RawIssuer) ||
		now.Before(cert.NotBefore) || now.After(cert.NotAfter) || len(cert.ExtKeyUsage) != 1 ||
		cert.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning || cert.SignatureAlgorithm != x509.SHA256WithRSA {
		return nil
	}
	var id, issuer, attrs, signature cryptobyte.String
	var serial big.Int
	if !signer.ReadASN1Integer(&v) || v != 1 || !signer.ReadASN1(&id, der.SEQUENCE) ||
		!id.ReadASN1Element(&issuer, der.SEQUENCE) || !bytes.Equal(cert.RawIssuer, issuer) ||
		!id.ReadASN1Integer(&serial) || !id.Empty() || cert.SerialNumber.Cmp(&serial) != 0 ||
		!algorithm(&signer, sha256OID) || !signer.ReadASN1Element(&attrs, explicit0) ||
		!algorithm(&signer, "1.2.840.113549.1.1.1") || !signer.ReadASN1(&signature, der.OCTET_STRING) || !signer.Empty() {
		return nil
	}
	// RFC 5652 §5.4: signature input uses the SET tag, not the implicit [0].
	signed := bytes.Clone(attrs)
	signed[0] = byte(der.SET)
	if cert.CheckSignature(x509.SHA256WithRSA, signed, signature) != nil || !attributesMatch(signed, contentDigest[:]) {
		return nil
	}
	return cert.Raw
}

func attributesMatch(raw cryptobyte.String, digest []byte) bool {
	var attrs cryptobyte.String
	if !raw.ReadASN1(&attrs, der.SET) || !raw.Empty() {
		return false
	}
	var typ, hash bool
	for !attrs.Empty() {
		var attr, set, value cryptobyte.String
		var id asn1.ObjectIdentifier
		if !attrs.ReadASN1(&attr, der.SEQUENCE) || !attr.ReadASN1ObjectIdentifier(&id) ||
			!attr.ReadASN1(&set, der.SET) || !attr.Empty() {
			return false
		}
		switch id.String() {
		case "1.2.840.113549.1.9.3":
			if typ || !readOID(&set, spcOID) || !set.Empty() {
				return false
			}
			typ = true
		case "1.2.840.113549.1.9.4":
			if hash || !set.ReadASN1(&value, der.OCTET_STRING) || !set.Empty() || !bytes.Equal(value, digest) {
				return false
			}
			hash = true
		}
	}
	return typ && hash
}

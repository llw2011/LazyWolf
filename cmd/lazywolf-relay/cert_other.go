//go:build !windows

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"os"
	"syscall"
	"time"

	"lazywolf/internal/relaypair"
)

const keyFile = "relay.key"

func identityFile(name string) bool { return name == keyFile }

func privateDir(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && fi.IsDir() && fi.Mode().Perm() == 0700
}

func privateFile(_ string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && st.Nlink == 1 &&
		fi.Mode().IsRegular() && fi.Mode().Perm() == 0600
}

// The persisted identity is a P-256 scalar and a checksum of its public
// point. A malformed or missing identity in an existing relay is fatal.
// The short-lived certificate can be renewed without changing the SPKI.
func (s *relayStore) key() (*ecdsa.PrivateKey, error) {
	curve := elliptic.P256()
	if s.fresh {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, err
		}
		raw, err := key.Bytes()
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		pub, err := key.PublicKey.Bytes()
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(pub)
		record := append(raw, sum[:]...)
		defer clear(record)
		_, err = s.writeNew(keyFile, record)
		return key, err
	}
	fi, err := s.root.Lstat(keyFile)
	if err != nil || !privateFile("", fi) || fi.Size() != 64 {
		return nil, relaypair.ErrRejected
	}
	f, err := s.root.Open(keyFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if now, err := f.Stat(); err != nil || !os.SameFile(fi, now) || !privateFile("", now) {
		return nil, relaypair.ErrRejected
	}
	var record [64]byte
	defer clear(record[:])
	if _, err := io.ReadFull(f, record[:]); err != nil {
		return nil, err
	}
	key, err := ecdsa.ParseRawPrivateKey(curve, record[:32])
	if err != nil {
		return nil, err
	}
	pub, err := key.PublicKey.Bytes()
	if err != nil || sha256.Sum256(pub) != [32]byte(record[32:]) {
		return nil, relaypair.ErrRejected
	}
	return key, nil
}

func (s *relayStore) certificate(address string) (tls.Certificate, error) {
	key, err := s.key()
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	host, _, _ := net.SplitHostPort(address)
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

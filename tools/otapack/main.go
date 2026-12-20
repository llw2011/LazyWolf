// otapack signs only an existing release whose digest matches its build manifest.
// The signer runs on the build computer. The console only needs the public key.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"lazywolf/internal/ota"
	"lazywolf/internal/secret"
)

const label = "LazyWolf OTA Ed25519 signing key v1"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	// Distribution checks have no need for access to the signing account.
	if len(args) == 6 && args[0] == "verify" {
		product, version, codeStr, bundle, digest := args[1], args[2], args[3], args[4], args[5]
		code, err := strconv.ParseInt(codeStr, 10, 64)
		if err != nil {
			return ota.ErrInvalid
		}
		if product == ota.Windows {
			code = ota.WindowsCode(version)
		}
		f, err := os.Open(bundle)
		if err != nil {
			return err
		}
		defer f.Close()
		s, _, err := ota.Inspect(f, product)
		m := s.Manifest
		if err != nil || m.Rollback || m.Version != version || m.Code != code || !strings.EqualFold(m.SHA256, digest) {
			return ota.ErrInvalid
		}
		fmt.Printf("Verified signed feed %s %s (%d bytes)\n", product, version, m.Size)
		return nil
	}
	home, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	vault := filepath.Join(home, "LazyWolfSigning")
	path := filepath.Join(vault, "ota-ed25519.dpapi")
	if len(args) == 1 && args[0] == "init" {
		if ota.ReleaseKey() != nil {
			return errors.New("OTA release key already configured")
		}
		if err := os.MkdirAll(vault, 0700); err != nil {
			return err
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		defer clear(priv)
		blob, err := secret.Protect(priv, label)
		if err != nil {
			return errors.New("cannot protect OTA signing key")
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return errors.New("cannot create new OTA signer; refusing to overwrite existing key")
		}
		_, err = f.Write(blob)
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join("internal", "ota", "release.pub"), []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0644)
	}
	if len(args) != 5 {
		return errors.New("invalid arguments")
	}
	product, version, codeStr, source, digest := args[0], args[1], args[2], args[3], args[4]
	code, err := strconv.ParseInt(codeStr, 10, 64)
	if err != nil {
		return ota.ErrInvalid
	}
	if product == ota.Windows {
		code = ota.WindowsCode(version)
	}
	if product != ota.Windows && product != ota.Android {
		return ota.ErrInvalid
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		return errors.New("OTA release signing key is unavailable")
	}
	raw, err := secret.Unprotect(blob, label)
	defer clear(raw)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return errors.New("cannot open OTA signing key")
	}
	key := ed25519.PrivateKey(raw)
	if !ota.ReleaseKey().Equal(key.Public()) {
		return errors.New("signer does not match the embedded trust root")
	}
	f, err := os.Open(source)
	if err != nil {
		return err
	}
	defer f.Close()
	out, err := os.CreateTemp(filepath.Dir(source), ".ota-writing-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()
	m := ota.Manifest{Product: product, Version: version, Code: code}
	signed, err := ota.Pack(out, f, m, key)
	if err != nil || !strings.EqualFold(signed.Manifest.SHA256, digest) {
		return errors.New("invalid release or unexpected build digest")
	}
	if err = out.Sync(); err != nil {
		return err
	}
	check, _, err := ota.Inspect(out, product)
	if err != nil || check != signed {
		return ota.ErrInvalid
	}
	if err = out.Close(); err != nil {
		return err
	}
	dst := filepath.Join(filepath.Dir(source), product+".lwupdate")
	if err = os.Rename(out.Name(), dst); err != nil {
		return err
	}
	fmt.Printf("Verified signed %s %s (%d bytes) -> %s\n", product, version, signed.Manifest.Size, dst)
	return nil
}

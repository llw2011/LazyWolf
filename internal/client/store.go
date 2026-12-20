package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"lazywolf/internal/clientserviceid"
	"lazywolf/internal/keys"
	"lazywolf/internal/lock"
	"lazywolf/internal/paths"
	"lazywolf/internal/secret"
	"lazywolf/internal/store"
)

// Files in a profile directory <data>\client\<name>\.
const (
	ProfileFile     = "profile.json"  // non-secret settings
	SecretsFile     = "secrets.dpapi" // device private key + PSK, DPAPI (current user)
	RelaySecretFile = "relay.dpapi"   // LWRP HELLO secret only, DPAPI (current user)
	StatusFile      = "status.json"   // written by client run (reserved)
	LockFile        = "client.lock"   // held by client run (reserved)

	secretsLabel     = "client-secrets"
	relaySecretLabel = "client-relay"
	maxProfileSize   = 1 << 20
)

// ErrNotFound reports a missing profile.
var ErrNotFound = errors.New("client: profile not found")

// ErrServiceManaged protects the original user profile for rollback,
// even while the service is stopped or waiting for a network.
var ErrServiceManaged = errors.New("client: this profile is managed by the Windows client service")

var serviceManaged = clientserviceid.Managed

// Root is the directory holding all client profiles under a LazyWolf data
// dir (%LOCALAPPDATA%\LazyWolf by default).
func Root(dataDir string) string { return filepath.Join(dataDir, "client") }

// Dir is the profile directory for name.
func Dir(dataDir, name string) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	return filepath.Join(Root(dataDir), name), nil
}

// Key writers receive the profile directory, not its data root and name.
func managedProfileDir(dir string) bool {
	dir = filepath.Clean(dir)
	root := filepath.Dir(dir)
	data := filepath.Dir(root)
	return strings.EqualFold(root, Root(data)) && serviceManaged(data, filepath.Base(dir))
}

// List returns the profile names present (directories with a profile.json).
func List(dataDir string) ([]string, error) {
	ents, err := os.ReadDir(Root(dataDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && ValidName(e.Name()) == nil {
			if _, err := os.Stat(filepath.Join(Root(dataDir), e.Name(), ProfileFile)); err == nil {
				out = append(out, e.Name())
			}
		}
	}
	return out, nil
}

// Load reads and validates name's profile.json (unknown fields refused).
func Load(dataDir, name string) (*Profile, error) {
	dir, err := Dir(dataDir, name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, ProfileFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxProfileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxProfileSize {
		return nil, fmt.Errorf("%w: %s too large", ErrProfile, ProfileFile)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Profile
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrProfile, ProfileFile, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: %s: trailing data", ErrProfile, ProfileFile)
	}
	if p.Name != name {
		return nil, fmt.Errorf("%w: %s names profile %q, directory is %q", ErrProfile, ProfileFile, p.Name, name)
	}
	if p.Endpoints == nil {
		p.Endpoints = []string{}
	}
	if p.Forwards == nil {
		p.Forwards = []Forward{}
	}
	return &p, p.Validate()
}

// Save validates p and atomically replaces its profile.json. The profile
// directory must exist.
func Save(dataDir string, p *Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	dir, err := Dir(dataDir, p.Name)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if serviceManaged(dataDir, p.Name) {
		return ErrServiceManaged
	}
	return store.WriteFileAtomic(dir, ProfileFile, append(b, '\n'))
}

// Secrets are a profile's keys. Zero when done.
type Secrets struct {
	PrivateKey   keys.PrivateKey
	PresharedKey keys.PresharedKey
	HasPSK       bool
}

// Zero wipes the keys.
func (s *Secrets) Zero() {
	s.PrivateKey.Zero()
	s.PresharedKey.Zero()
}

// secrets.dpapi plaintext: magic, flags (bit 0 = PSK present), private
// key, PSK (zeros when absent).
var secretsMagic = []byte("LWCS1")

const secretsLen = 5 + 1 + 2*keys.Len

// SaveSecrets seals s with DPAPI (current user) into dir\secrets.dpapi.
func SaveSecrets(dir string, s *Secrets) error {
	if managedProfileDir(dir) {
		return ErrServiceManaged
	}
	plain := make([]byte, 0, secretsLen)
	defer func() { clear(plain[:cap(plain)]) }()
	plain = append(plain, secretsMagic...)
	flags := byte(0)
	if s.HasPSK {
		flags = 1
	}
	plain = append(plain, flags)
	plain = append(plain, s.PrivateKey[:]...)
	plain = append(plain, s.PresharedKey[:]...)
	blob, err := secret.Protect(plain, secretsLabel)
	if err != nil {
		return fmt.Errorf("client: seal secrets: %w", err)
	}
	return store.WriteFileAtomic(dir, SecretsFile, blob)
}

// LoadSecrets unseals dir\secrets.dpapi.
func LoadSecrets(dir string) (Secrets, error) {
	blob, err := os.ReadFile(filepath.Join(dir, SecretsFile))
	if err != nil {
		return Secrets{}, fmt.Errorf("client: read secrets: %w", err)
	}
	plain, err := secret.Unprotect(blob, secretsLabel)
	if err != nil {
		return Secrets{}, fmt.Errorf("client: unseal secrets: %w", err)
	}
	defer clear(plain)
	if len(plain) != secretsLen || !bytes.HasPrefix(plain, secretsMagic) || plain[5]&^1 != 0 {
		return Secrets{}, errors.New("client: secrets.dpapi has an unknown format")
	}
	var s Secrets
	s.HasPSK = plain[5]&1 != 0
	copy(s.PrivateKey[:], plain[6:6+keys.Len])
	copy(s.PresharedKey[:], plain[6+keys.Len:])
	if s.PrivateKey.IsZero() || s.HasPSK == s.PresharedKey.IsZero() {
		s.Zero()
		return Secrets{}, errors.New("client: secrets.dpapi is inconsistent")
	}
	return s, nil
}

// relay.dpapi plaintext: magic + 32-byte HELLO secret.
// secrets.dpapi is a fixed-length LWCS1 blob; extending it would break
// older readers, so the relay secret lives in its own sealed file.
var relaySecretMagic = []byte("LWCR1")

const relaySecretLen = 5 + 32

// SaveRelaySecret seals the 32-byte LWRP HELLO secret into dir\relay.dpapi.
func SaveRelaySecret(dir string, hello []byte) error {
	if managedProfileDir(dir) {
		return ErrServiceManaged
	}
	if len(hello) != 32 {
		return fmt.Errorf("client: relay secret must be 32 bytes")
	}
	plain := make([]byte, 0, relaySecretLen)
	defer clear(plain[:cap(plain)])
	plain = append(plain, relaySecretMagic...)
	plain = append(plain, hello...)
	blob, err := secret.Protect(plain, relaySecretLabel)
	if err != nil {
		return fmt.Errorf("client: seal relay secret: %w", err)
	}
	return store.WriteFileAtomic(dir, RelaySecretFile, blob)
}

// LoadRelaySecret unseals dir\relay.dpapi. The caller must clear the result.
// ErrNotExist when the file is absent (profile claimed without a relay).
func LoadRelaySecret(dir string) ([]byte, error) {
	blob, err := os.ReadFile(filepath.Join(dir, RelaySecretFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("client: read relay secret: %w", err)
	}
	plain, err := secret.Unprotect(blob, relaySecretLabel)
	if err != nil {
		return nil, fmt.Errorf("client: unseal relay secret: %w", err)
	}
	defer clear(plain)
	if len(plain) != relaySecretLen || !bytes.HasPrefix(plain, relaySecretMagic) {
		return nil, errors.New("client: relay.dpapi has an unknown format")
	}
	out := append([]byte(nil), plain[5:]...)
	if len(out) != 32 {
		clear(out)
		return nil, errors.New("client: relay.dpapi is inconsistent")
	}
	return out, nil
}

// Import parses conf and creates profile name: dir (restricted ACL),
// secrets.dpapi, then profile.json. An existing profile is never
// overwritten. On failure nothing is left behind. conf is not modified;
// the caller wipes it.
func Import(dataDir, name string, conf []byte) (*Profile, error) {
	return importConf(dataDir, name, conf, nil)
}

// checkNew reports whether profile name can be created here: DPAPI is
// available, the name is valid and nothing exists at its directory.
func checkNew(dataDir, name, op string) (string, error) {
	if !secret.Supported() {
		return "", fmt.Errorf("client: %s: %w", op, secret.ErrUnsupported)
	}
	dir, err := Dir(dataDir, name)
	if err != nil {
		return "", err
	}
	if serviceManaged(dataDir, name) {
		return "", ErrServiceManaged
	}
	if _, err := os.Lstat(dir); err == nil {
		return "", fmt.Errorf("client: profile %q already exists (client remove -name %s first)", name, name)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return dir, nil
}

// importConf is Import with an optional edit of the new profile (claim
// sets its endpoints and console pin) before anything is written.
func importConf(dataDir, name string, conf []byte, edit func(*Profile) error) (*Profile, error) {
	if _, err := checkNew(dataDir, name, "import"); err != nil {
		return nil, err
	}
	c, err := ParseConf(conf)
	if err != nil {
		return nil, err
	}
	defer c.Zero()
	return importParsed(dataDir, name, &c, edit)
}

// importParsed creates profile name from an already parsed config (the
// caller still owns and wipes c): profile.json, then secrets.dpapi sealed
// and read back. On failure nothing is left behind.
func importParsed(dataDir, name string, c *Conf, edit func(*Profile) error) (*Profile, error) {
	dir, err := checkNew(dataDir, name, "import")
	if err != nil {
		return nil, err
	}
	p, err := NewProfile(name, c)
	if err != nil {
		return nil, err
	}
	if edit != nil {
		if err := edit(p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
	}
	if _, err := os.Lstat(dir); err == nil {
		return nil, fmt.Errorf("client: profile %q already exists (client remove -name %s first)", name, name)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := paths.Ensure(dir); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
			_ = os.Remove(Root(dataDir))
		}
	}()
	s := Secrets{PrivateKey: c.PrivateKey, PresharedKey: c.PresharedKey, HasPSK: c.HasPSK}
	err = SaveSecrets(dir, &s)
	s.Zero()
	if err != nil {
		return nil, err
	}
	back, err := LoadSecrets(dir)
	if err != nil {
		return nil, err
	}
	same := back.PrivateKey == c.PrivateKey && back.PresharedKey == c.PresharedKey && back.HasPSK == c.HasPSK
	back.Zero()
	if !same {
		return nil, errors.New("client: secrets.dpapi did not read back")
	}
	if err := Save(dataDir, p); err != nil {
		return nil, err
	}
	ok = true
	return p, nil
}

// Running reports whether a client run holds the profile's lock.
func Running(dir string) (bool, error) {
	return lock.Held(filepath.Join(dir, LockFile))
}

// Remove deletes profile name locally (profile, secrets, status). It
// takes client.lock itself first (TryLock: it never waits) and refuses
// when a client run holds it, so a run cannot start while the files go.
// The lock file, which cannot be deleted while open, goes last after the
// lock is released; a run starting in that instant finds no profile.
// The device stays registered on the server until revoked there. The
// client root is removed when it becomes empty.
func Remove(dataDir, name string) error {
	dir, err := Dir(dataDir, name)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	lockPath := filepath.Join(dir, LockFile)
	l, err := lock.Acquire(lockPath)
	if err != nil {
		if errors.Is(err, lock.ErrHeld) {
			return fmt.Errorf("client: profile %q is in use by client run; stop it first", name)
		}
		return err
	}
	if serviceManaged(dataDir, name) {
		_ = l.Release()
		return ErrServiceManaged
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		l.Release()
		return err
	}
	var errs []error
	// profile.json last: a profile without it is no longer listed or loaded.
	slices.SortStableFunc(ents, func(a, b fs.DirEntry) int {
		return boolInt(a.Name() == ProfileFile) - boolInt(b.Name() == ProfileFile)
	})
	for _, e := range ents {
		if e.Name() == LockFile {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	l.Release()
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if left, _ := os.ReadDir(Root(dataDir)); len(left) == 0 {
		_ = os.Remove(Root(dataDir))
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Names is a helper for messages: profile names, or "none".
func Names(dataDir string) string {
	n, _ := List(dataDir)
	if len(n) == 0 {
		return "none"
	}
	slices.Sort(n)
	return fmt.Sprint(n)
}

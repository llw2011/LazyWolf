package relaypair

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"lazywolf/internal/paths"
	"lazywolf/internal/secret"
	"lazywolf/internal/store"
)

const (
	identityFile  = "host-identity.dpapi"
	pendingFile   = "host-pending.dpapi"
	identityLabel = "relaypair/host-identity/v1"
	maxIdentity   = 4096
)

// Identity belongs to one pairing. Create and reopen it under the same
// Windows service account. Copies share key storage and close together.
type Identity struct {
	*identitySecret
}

type identitySecret struct {
	mu    sync.RWMutex
	key   []byte
	entry string // immutable after creation, sealed together with the control address
}

func (Identity) String() string   { return "[relay identity]" }
func (Identity) GoString() string { return "[relay identity]" }

func NewIdentity() (*Identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, ErrRejected
	}
	raw, err := key.Bytes()
	if err != nil || len(raw) != 32 {
		clear(raw)
		return nil, ErrRejected
	}
	return &Identity{&identitySecret{key: raw}}, nil
}

func (id *Identity) Public() HostKey {
	if id == nil || id.identitySecret == nil {
		return HostKey{}
	}
	id.mu.RLock()
	defer id.mu.RUnlock()
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), id.key)
	if err != nil {
		return HostKey{}
	}
	pub, err := key.PublicKey.Bytes()
	if err != nil || len(pub) != len(HostKey{}) {
		return HostKey{}
	}
	return HostKey(pub)
}

func (id *Identity) sign(digest []byte) []byte {
	if id == nil || id.identitySecret == nil || len(digest) != 32 {
		return nil
	}
	id.mu.RLock()
	defer id.mu.RUnlock()
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), id.key)
	if err != nil {
		return nil
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		return nil
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

func (id *Identity) Close() {
	if id == nil || id.identitySecret == nil {
		return
	}
	id.mu.Lock()
	defer id.mu.Unlock()
	clear(id.key)
	id.key = nil
}

// An existing private directory is required even on the first save. A
// missing key is distinct from missing storage or an unsafe location.
func identityPath(dir, name string) (string, error) {
	if name != identityFile && name != pendingFile {
		return "", ErrRejected
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || checkPath(dir) != nil {
		return "", ErrRejected
	}
	if ok, _, err := paths.CheckRestricted(dir); err != nil || !ok {
		return "", ErrRejected
	}
	path := filepath.Join(dir, name)
	if err := checkPath(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return path, os.ErrNotExist
		}
		return "", ErrRejected
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return "", ErrRejected
	}
	return path, nil
}

// Pending and active records use the same DPAPI label so promotion is a
// single rename. Legacy identities contain only the control address. A
// device binding adds a NUL separator and the validated public address.
func (id *Identity) save(dir, name string, target Target) error {
	if id == nil || id.identitySecret == nil || !target.valid() {
		return ErrRejected
	}
	id.mu.RLock()
	defer id.mu.RUnlock()
	if _, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), id.key); err != nil {
		return ErrRejected
	}
	if _, err := identityPath(dir, name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrRejected
	}
	address := target.Address
	if id.entry != "" {
		address += "\x00" + id.entry
	}
	data := make([]byte, 64+len(address))
	defer clear(data)
	copy(data[:32], id.key)
	copy(data[32:64], target.Pin[:])
	copy(data[64:], address)
	blob, err := secret.Protect(data, identityLabel)
	if err != nil || len(blob) == 0 || len(blob) > maxIdentity {
		return ErrRejected
	}
	if err := store.WriteFileAtomic(dir, name, blob); err != nil {
		return ErrRejected
	}
	return nil
}

// loadIdentity never provisions a replacement for a missing or corrupt key.
func loadIdentity(dir, name string) (*Identity, Target, error) {
	path, err := identityPath(dir, name)
	if err != nil {
		return nil, Target{}, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxIdentity {
		return nil, Target{}, ErrRejected
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, Target{}, ErrRejected
	}
	defer f.Close()
	if stat, err := f.Stat(); err != nil || !os.SameFile(info, stat) {
		return nil, Target{}, ErrRejected
	}
	blob, err := io.ReadAll(io.LimitReader(f, maxIdentity+1))
	if err != nil || int64(len(blob)) != info.Size() {
		return nil, Target{}, ErrRejected
	}
	data, err := secret.Unprotect(blob, identityLabel)
	defer clear(data)
	if err != nil || len(data) <= 64 {
		return nil, Target{}, ErrRejected
	}
	var target Target
	copy(target.Pin[:], data[32:64])
	control, entry, bound := strings.Cut(string(data[64:]), "\x00")
	target.Address = control
	if bound {
		if addr, err := Address(entry); err != nil || addr != entry || addr == control {
			return nil, Target{}, ErrRejected
		}
	}
	if _, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), data[:32]); err != nil || !target.valid() {
		return nil, Target{}, ErrRejected
	}
	raw := append([]byte(nil), data[:32]...)
	return &Identity{&identitySecret{key: raw, entry: entry}}, target, nil
}

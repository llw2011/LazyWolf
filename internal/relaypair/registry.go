package relaypair

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"lazywolf/internal/paths"
)

// HostKey is an uncompressed SEC 1 public key on P-256. The pairing protocol
// must verify proof of possession before calling Register.
type HostKey [65]byte

func (k HostKey) parsed() (*ecdsa.PublicKey, error) {
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), k[:])
	if err != nil {
		return nil, ErrRejected
	}
	return pub, nil
}

const (
	registryFile = "hosts-v1.json"
	maxHosts     = 1024
	maxPending   = 64
)

type pendingPair struct {
	replace HostKey
	expires time.Time
}

// Registry has one owner per private directory. Only the allowlist survives
// a restart. Invitations are indexed by digest and never serialized.
type Registry struct {
	mu      sync.Mutex
	dir     string
	base    os.FileInfo
	now     func() time.Time
	hosts   map[HostKey]bool
	pending map[[32]byte]pendingPair
	// A public entry belongs to one household. When attached, serialize
	// revocation with acceptance of authenticated return connections.
	gateway *Gateway
}

func NewRegistry(dir string, now func() time.Time) (*Registry, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrRejected
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, ErrRejected
	}
	if now == nil {
		now = time.Now
	}
	r := &Registry{dir: dir, base: info, now: now, pending: make(map[[32]byte]pendingPair)}
	root, err := r.open()
	if err != nil {
		return nil, ErrRejected
	}
	defer root.Close()
	r.hosts, err = readHosts(root)
	if err != nil {
		return nil, ErrRejected
	}
	return r, nil
}

func (r *Registry) Authorized(key HostKey) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hosts[key]
}

// Hosts exposes only registered public identities, never pending credentials.
func (r *Registry) Hosts() []HostKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.SortedFunc(maps.Keys(r.hosts), func(a, b HostKey) int {
		return bytes.Compare(a[:], b[:])
	})
}

// Cancel invalidates an outstanding invitation without touching its
// replacement target. Register and Cancel serialize on the same lock.
func (s *Service) Cancel(i Invitation) error {
	r := s.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	hash := sha256.Sum256(i.token[:])
	if _, ok := r.pending[hash]; !ok || i.target != s.target {
		return ErrRejected
	}
	delete(r.pending, hash)
	return nil
}

// Issue with a zero replacement adds a host. A rotation never retires the
// original key until the replacement has been committed successfully.
func (r *Registry) Issue(replace HostKey, ttl time.Duration) ([32]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	maps.DeleteFunc(r.pending, func(_ [32]byte, p pendingPair) bool { return !now.Before(p.expires) })
	if ttl <= 0 || ttl > 15*time.Minute || len(r.pending) >= maxPending ||
		(r.gateway != nil && replace == (HostKey{}) && len(r.hosts) != 0) ||
		(replace == HostKey{} && len(r.hosts) >= maxHosts) || (replace != HostKey{} && !r.hosts[replace]) {
		return [32]byte{}, ErrRejected
	}
	var token [32]byte
	rand.Read(token[:])
	r.pending[sha256.Sum256(token[:])] = pendingPair{replace, now.Add(ttl)}
	return token, nil
}

func (r *Registry) Register(token [32]byte, key HostKey) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	hash := sha256.Sum256(token[:])
	p, ok := r.pending[hash]
	if !ok || !r.now().Before(p.expires) || r.hosts[key] {
		return ErrRejected
	}
	if _, err := key.parsed(); err != nil {
		return ErrRejected
	}
	if err := r.change(p.replace, key); err != nil {
		return err
	}
	delete(r.pending, hash)
	return nil
}

func (r *Registry) Revoke(key HostKey) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if key == (HostKey{}) {
		return ErrRejected
	}
	return r.change(key, HostKey{})
}

// The lock covers validation, the file replacement and consumption of all
// pending rotations for the old registration, even if that key later rejoins.
func (r *Registry) change(old, key HostKey) error {
	next := maps.Clone(r.hosts)
	if old != (HostKey{}) {
		if !next[old] {
			return ErrRejected
		}
		delete(next, old)
	}
	if key != (HostKey{}) {
		next[key] = true
	}
	if len(next) > maxHosts || (r.gateway != nil && len(next) > 1) {
		return ErrRejected
	}
	root, err := r.open()
	if err != nil {
		return ErrRejected
	}
	defer root.Close()
	current, err := readHosts(root)
	if err != nil || !maps.Equal(current, r.hosts) || writeHosts(root, next) != nil {
		return ErrRejected
	}
	r.hosts = next
	// First enrolment in a single-home gateway consumes all competing
	// invitations, even if the winning household is later removed.
	if r.gateway != nil && old == (HostKey{}) {
		clear(r.pending)
	}
	if old != (HostKey{}) {
		if r.gateway != nil {
			r.gateway.disconnectLocked(old)
		}
		maps.DeleteFunc(r.pending, func(_ [32]byte, p pendingPair) bool { return p.replace == old })
	}
	return nil
}

func (r *Registry) open() (*os.Root, error) {
	if checkPath(r.dir) != nil {
		return nil, ErrRejected
	}
	if ok, _, err := paths.CheckRestricted(r.dir); err != nil || !ok {
		return nil, ErrRejected
	}
	root, err := os.OpenRoot(r.dir)
	if err != nil {
		return nil, ErrRejected
	}
	if info, err := root.Stat("."); err != nil || !os.SameFile(r.base, info) {
		root.Close()
		return nil, ErrRejected
	}
	return root, nil
}

func readHosts(root *os.Root) (map[HostKey]bool, error) {
	const limit = (2*len(HostKey{})+3)*maxHosts + 2 // JSON array of quoted hex keys
	hosts := make(map[HostKey]bool)
	info, err := root.Lstat(registryFile)
	if os.IsNotExist(err) {
		return hosts, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit) ||
		checkPath(filepath.Join(root.Name(), registryFile)) != nil {
		return nil, ErrRejected
	}
	f, err := root.Open(registryFile)
	if err != nil {
		return nil, ErrRejected
	}
	defer f.Close()
	if current, err := f.Stat(); err != nil || !os.SameFile(info, current) {
		return nil, ErrRejected
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	var keys []string
	if err != nil || len(data) > limit || json.Unmarshal(data, &keys) != nil || keys == nil || len(keys) > maxHosts {
		return nil, ErrRejected
	}
	for _, s := range keys {
		var key HostKey
		if len(s) != 2*len(key) {
			return nil, ErrRejected
		}
		if _, err := hex.Decode(key[:], []byte(s)); err != nil || hosts[key] {
			return nil, ErrRejected
		}
		if _, err := key.parsed(); err != nil {
			return nil, ErrRejected
		}
		hosts[key] = true
	}
	return hosts, nil
}

func writeHosts(root *os.Root, hosts map[HostKey]bool) error {
	keys := make([]string, 0, len(hosts))
	for k := range hosts {
		keys = append(keys, hex.EncodeToString(k[:]))
	}
	slices.Sort(keys)
	data, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	tmp := ".hosts-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil || checkPath(filepath.Join(root.Name(), tmp)) != nil {
		return ErrRejected
	}
	if err := root.Rename(tmp, registryFile); err != nil {
		return err
	}
	// The rename is the commit point. Directory sync is not supported on
	// every platform, and a subsequent error cannot roll the rename back.
	if dir, err := root.Open("."); err == nil {
		_ = dir.Sync()
		dir.Close()
	}
	return nil
}

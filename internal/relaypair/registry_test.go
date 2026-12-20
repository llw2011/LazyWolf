package relaypair

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lazywolf/internal/paths"
)

func mustRegistry(t *testing.T, dir string, now func() time.Time) *Registry {
	t.Helper()
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	if err := checkPath(dir); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := paths.CheckRestricted(dir); err != nil {
		t.Fatal(err)
	} else if !ok {
		if err := paths.Restrict(dir); err != nil {
			t.Fatal(err)
		}
	}
	r, err := NewRegistry(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustIssue(t *testing.T, r *Registry, replace HostKey) [32]byte {
	t.Helper()
	token, err := r.Issue(replace, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestRegistryRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pairings")
	r := mustRegistry(t, dir, nil)
	key, other := newTestIdentity(t).Public(), newTestIdentity(t).Public()
	token := mustIssue(t, r, HostKey{})
	if _, ok := r.pending[sha256.Sum256(token[:])]; !ok {
		t.Fatal("invitation not indexed by digest")
	}
	if r.Register(token, HostKey{}) != ErrRejected || r.Register(token, key) != nil ||
		r.Register(token, other) != ErrRejected || !r.Authorized(key) {
		t.Fatal("unexpected activation or replay")
	}
	unused := mustIssue(t, r, HostKey{})
	if r.Register(unused, key) != ErrRejected {
		t.Fatal("accepted duplicate host")
	}
	raw, err := os.ReadFile(filepath.Join(dir, registryFile))
	if err != nil || string(raw) != `["`+hex.EncodeToString(key[:])+`"]` {
		t.Fatal("unexpected persisted fields")
	}
	r = mustRegistry(t, dir, nil)
	if !r.Authorized(key) || r.Register(unused, other) != ErrRejected || r.Authorized(other) {
		t.Fatal("restart lost host or preserved invitation")
	}
	if r.Revoke(key) != nil || mustRegistry(t, dir, nil).Authorized(key) {
		t.Fatal("revocation did not persist")
	}
}

func TestRegistryInvitationBounds(t *testing.T) {
	now := time.Now()
	r := mustRegistry(t, t.TempDir(), func() time.Time { return now })
	for _, ttl := range []time.Duration{-1, 0, 15*time.Minute + 1} {
		if _, err := r.Issue(HostKey{}, ttl); err != ErrRejected {
			t.Fatal("invalid lifetime accepted")
		}
	}
	token := mustIssue(t, r, HostKey{})
	for i := 1; i < maxPending; i++ {
		mustIssue(t, r, HostKey{})
	}
	if _, err := r.Issue(HostKey{}, time.Minute); err != ErrRejected {
		t.Fatal("accepted too many pending invitations")
	}
	now = now.Add(time.Minute)
	if r.Register(token, newTestIdentity(t).Public()) != ErrRejected {
		t.Fatal("expired invitation accepted")
	}
	mustIssue(t, r, HostKey{})
	if len(r.pending) != 1 {
		t.Fatal("expired invitations not released")
	}
}

func TestRegistryOneWinner(t *testing.T) {
	r := mustRegistry(t, t.TempDir(), nil)
	token := mustIssue(t, r, HostKey{})
	start, done := make(chan struct{}), make(chan error, 16)
	keys := make([]HostKey, cap(done))
	for i := range keys {
		keys[i] = newTestIdentity(t).Public()
	}
	for _, key := range keys {
		go func() {
			<-start
			done <- r.Register(token, key)
		}()
	}
	close(start)
	winners := 0
	for range cap(done) {
		if err := <-done; err == nil {
			winners++
		} else if err != ErrRejected {
			t.Error("unexpected error")
		}
	}
	if winners != 1 || len(r.hosts) != 1 {
		t.Fatal("expected one winner")
	}
}

func TestRegistryRotationInvalidatesPriorInvitations(t *testing.T) {
	for _, revoke := range []bool{true, false} {
		r := mustRegistry(t, t.TempDir(), nil)
		a, b, c := newTestIdentity(t).Public(), newTestIdentity(t).Public(), newTestIdentity(t).Public()
		if _, err := r.Issue(a, time.Minute); err != ErrRejected {
			t.Fatal("rotation for unknown host")
		}
		if r.Register(mustIssue(t, r, HostKey{}), a) != nil {
			t.Fatal("register")
		}
		stale := mustIssue(t, r, a)
		if revoke {
			if r.Revoke(a) != nil {
				t.Fatal("revoke")
			}
		} else if r.Register(mustIssue(t, r, a), b) != nil || !r.Authorized(b) {
			t.Fatal("rotate")
		}
		if r.Authorized(a) || r.Register(mustIssue(t, r, HostKey{}), a) != nil ||
			r.Register(stale, c) != ErrRejected || !r.Authorized(a) || r.Authorized(c) {
			t.Fatal("old invitation affected a later registration")
		}
	}
}

func TestRegistryFailureKeepsOldRegistration(t *testing.T) {
	dir := t.TempDir()
	r := mustRegistry(t, dir, nil)
	a, b := newTestIdentity(t).Public(), newTestIdentity(t).Public()
	if r.Register(mustIssue(t, r, HostKey{}), a) != nil {
		t.Fatal("register")
	}
	token := mustIssue(t, r, a)
	path := filepath.Join(dir, registryFile)
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if r.Register(token, b) != ErrRejected || r.Revoke(a) != ErrRejected || !r.Authorized(a) || r.Authorized(b) {
		t.Fatal("failed commit changed authorization")
	}
	if err := os.Rename(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if r.Register(token, b) != nil || r.Authorized(a) || !r.Authorized(b) {
		t.Fatal("could not retry rotation")
	}
}

func TestRegistryRejectsMalformedHostKey(t *testing.T) {
	dir := t.TempDir()
	r := mustRegistry(t, dir, nil)
	token := mustIssue(t, r, HostKey{})
	invalid := HostKey{4} // correct tag and length, but (0, 0) is off curve
	if r.Register(token, invalid) != ErrRejected || r.Authorized(invalid) {
		t.Fatal("off-curve point accepted")
	}
	if r.Register(token, newTestIdentity(t).Public()) != nil {
		t.Fatal("invalid key consumed invitation")
	}
	bad := `["` + hex.EncodeToString(invalid[:]) + `"]`
	if err := os.WriteFile(filepath.Join(dir, registryFile), []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRegistry(dir, nil); err != ErrRejected {
		t.Fatal("loaded off-curve point")
	}
}

func TestRegistryRequiresPreparedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not-created")
	if _, err := NewRegistry(dir, nil); err != ErrRejected {
		t.Fatal("accepted missing directory")
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("registry created a directory")
	}
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := paths.CheckRestricted(dir); err != nil {
		t.Fatal(err)
	} else if !ok {
		if _, err := NewRegistry(dir, nil); err != ErrRejected {
			t.Fatal("accepted insecure directory")
		}
	}
}

func TestRegistryRejectsInvalidStateAndLinks(t *testing.T) {
	dir := t.TempDir()
	mustRegistry(t, dir, nil)
	path := filepath.Join(dir, registryFile)
	if err := os.WriteFile(path, []byte("null"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRegistry(dir, nil); err != ErrRejected {
		t.Fatal("invalid state accepted")
	}
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+".link"); err != nil {
		t.Skip("hard links unavailable")
	}
	if _, err := NewRegistry(dir, nil); err != ErrRejected {
		t.Fatal("multiply linked allowlist accepted")
	}
}

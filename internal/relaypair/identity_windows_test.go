package relaypair

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"lazywolf/internal/paths"
	"lazywolf/internal/secret"
)

func privateIdentityDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := paths.Restrict(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func freshIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Close)
	return id
}

func identityTestTarget() Target {
	return Target{Address: "service.example:443", Pin: sha256.Sum256([]byte("test relay"))}
}

func TestIdentityPersistsProtectedPair(t *testing.T) {
	dir := privateIdentityDir(t)
	if _, _, err := loadIdentity(dir, identityFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected missing identity")
	}
	id := freshIdentity(t)
	pub := id.Public()
	target := identityTestTarget()
	if fmt.Sprintf("%v", id) != "[relay identity]" || fmt.Sprintf("%#v", *id) != "[relay identity]" {
		t.Fatal("identity is not redacted")
	}
	if id.sign(nil) != nil || id.sign(make([]byte, 33)) != nil {
		t.Fatal("unexpected digest size accepted")
	}
	if err := id.save(dir, pendingFile, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, pendingFile), filepath.Join(dir, identityFile)); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil || bytes.Contains(blob, id.key) || bytes.Contains(blob, []byte(target.Address)) || bytes.Contains(blob, target.Pin[:]) {
		t.Fatal("pairing data was not sealed")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("unexpected identity files")
	}
	key := id.key
	digest := sha256.Sum256([]byte("test confirmation"))
	id.Close()
	id.Close()
	if !bytes.Equal(key, make([]byte, 32)) {
		t.Fatal("private key not cleared")
	}
	for _, closed := range []*Identity{nil, {}, id} {
		closed.Close()
		if closed.Public() != (HostKey{}) || closed.sign(digest[:]) != nil || !errors.Is(closed.save(dir, identityFile, target), ErrRejected) {
			t.Fatal("empty or closed identity accepted")
		}
	}
	restored, paired, err := loadIdentity(dir, identityFile)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	verify, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub[:])
	sig := restored.sign(digest[:])
	if err != nil || paired != target || restored.Public() != pub || len(sig) != 64 ||
		!ecdsa.Verify(verify, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("reloaded identity cannot confirm")
	}
}

func TestIdentityReplaceAndFailure(t *testing.T) {
	dir := privateIdentityDir(t)
	active, next := freshIdentity(t), freshIdentity(t)
	target := identityTestTarget()
	if active.Public() == next.Public() || active.save(dir, identityFile, target) != nil {
		t.Fatal("failed to establish distinct identities")
	}
	// An open handle without delete sharing prevents the final rename.
	hold, err := os.Open(filepath.Join(dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	err = next.save(dir, identityFile, target)
	hold.Close()
	if !errors.Is(err, ErrRejected) {
		t.Fatal("replaced a locked file")
	}
	check := func(want HostKey) {
		t.Helper()
		got, paired, err := loadIdentity(dir, identityFile)
		if err != nil {
			t.Fatal(err)
		}
		defer got.Close()
		if got.Public() != want || paired != target {
			t.Fatal("incorrect persisted identity")
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
			t.Fatal("unexpected file after replacement")
		}
	}
	check(active.Public())
	if err := next.save(dir, identityFile, target); err != nil {
		t.Fatal(err)
	}
	check(next.Public())
}

func TestIdentityRejectsMalformedSealedData(t *testing.T) {
	dir := privateIdentityDir(t)
	id, target := freshIdentity(t), identityTestTarget()
	seal := func(label string, key []byte, dest Target) []byte {
		t.Helper()
		data := make([]byte, 64+len(dest.Address))
		defer clear(data)
		copy(data[:32], key)
		copy(data[32:64], dest.Pin[:])
		copy(data[64:], dest.Address)
		blob, err := secret.Protect(data, label)
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}
	short, err := secret.Protect([]byte("short"), identityLabel)
	if err != nil {
		t.Fatal(err)
	}
	for _, blob := range [][]byte{
		nil, short, []byte("damaged"), make([]byte, maxIdentity+1),
		seal(identityLabel+"-other", id.key, target),
		seal(identityLabel, make([]byte, 32), target),
		seal(identityLabel, id.key, Target{Address: target.Address}),
		seal(identityLabel, id.key, Target{Address: "not valid", Pin: target.Pin}),
	} {
		if err := os.WriteFile(filepath.Join(dir, identityFile), blob, 0600); err != nil {
			t.Fatal(err)
		}
		if id, target, err := loadIdentity(dir, identityFile); id != nil || target != (Target{}) || !errors.Is(err, ErrRejected) {
			t.Fatal("invalid protected identity accepted")
		}
	}
}

func TestIdentityRejectsUnsafePaths(t *testing.T) {
	original, other := freshIdentity(t), freshIdentity(t)
	source := privateIdentityDir(t)
	target := identityTestTarget()
	if err := original.save(source, identityFile, Target{}); !errors.Is(err, ErrRejected) {
		t.Fatal("invalid target accepted")
	}
	if err := original.save(source, "other.dpapi", target); !errors.Is(err, ErrRejected) {
		t.Fatal("unexpected filename accepted")
	}
	if err := original.save(source, identityFile, target); err != nil {
		t.Fatal(err)
	}
	reject := func(t *testing.T, dir string) {
		t.Helper()
		if id, _, err := loadIdentity(dir, identityFile); id != nil || !errors.Is(err, ErrRejected) {
			t.Fatal("read an unsafe path")
		}
		if !errors.Is(other.save(dir, identityFile, target), ErrRejected) {
			t.Fatal("wrote to an unsafe path")
		}
	}
	t.Run("inherited access", func(t *testing.T) {
		dir := filepath.Join(privateIdentityDir(t), "unprotected")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		reject(t, dir)
	})
	t.Run("directory link", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(source, link); err != nil {
			t.Skip("symbolic links unavailable")
		}
		reject(t, link)
	})
	t.Run("file link", func(t *testing.T) {
		dir := privateIdentityDir(t)
		if err := os.Symlink(filepath.Join(source, identityFile), filepath.Join(dir, identityFile)); err != nil {
			t.Skip("symbolic links unavailable")
		}
		reject(t, dir)
	})
	t.Run("hard link", func(t *testing.T) {
		dir := privateIdentityDir(t)
		if err := os.Link(filepath.Join(source, identityFile), filepath.Join(dir, identityFile)); err != nil {
			t.Fatal(err)
		}
		reject(t, dir)
	})
}

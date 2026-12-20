//go:build windows

package hostsetup

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestHostInstallUsesOnlyHostRole(t *testing.T) {
	if hostArgs != "/ALLUSERS /ROLE=host /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /NOCLOSEAPPLICATIONS" {
		t.Fatal(hostArgs)
	}
}

func TestInstallVerifiesAndLocksBeforeLaunch(t *testing.T) {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("good")))
	for _, tc := range []struct {
		name, data string
		failure    error
		expected   error
	}{
		{"ok", "good", nil, nil}, {"changed", "Good", nil, ErrVerify}, {"failed", "go", ErrDownload, ErrDownload},
		{"cancel", "good", nil, context.Canceled}, {"elevation canceled", "good", nil, ErrInstall},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			verified, called := false, false
			err := stage(ctx, base, func(out *os.File) error {
				if _, err := io.WriteString(out, tc.data); err != nil {
					return err
				}
				return tc.failure
			}, 4, digest, func(phase Phase, _ int) {
				if phase == Verifying {
					verified = true
					if tc.name == "cancel" {
						cancel()
					}
				}
			}, func(path string) error {
				called = true
				if !verified || filepath.Base(path) != Filename || filepath.Dir(filepath.Dir(path)) != base {
					t.Fatal("unexpected image")
				}
				if err := os.WriteFile(path, []byte("different"), 0600); err == nil {
					t.Fatal("unlocked image")
				}
				if err := os.Rename(path, path+".moved"); err == nil {
					t.Fatal("rename allowed")
				}
				if err := os.Rename(filepath.Dir(path), filepath.Dir(path)+"-moved"); err == nil {
					t.Fatal("parent rename allowed")
				}
				if tc.name == "elevation canceled" {
					return ErrInstall
				}
				return nil
			})
			if !errors.Is(err, tc.expected) || called != (tc.expected == nil || tc.expected == ErrInstall) {
				t.Fatalf("launch=%t error=%v", called, err)
			}
			if left, err := os.ReadDir(base); err != nil || len(left) != 0 {
				t.Fatal("staging not cleaned", left, err)
			}
		})
	}
}

// A checkout need not include the signed release. Where available, check
// the actual bytes without executing anything or making a network request.
func TestPublishedSetupPin(t *testing.T) {
	path := filepath.Join("..", "..", "artifacts", "releases", "host-bootstrap", "0.1.69", Filename)
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("signed setup not in local release directory")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if !matches(file, imageSize, imageSHA256) {
		t.Fatal("published setup pin does not match the release")
	}
}

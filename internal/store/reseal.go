package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"lazywolf/internal/secret"
)

// ResealMachine decrypts secrets.dpapi with the current Windows account and
// re-encrypts it with DPAPI local-machine scope so a LocalSystem service can
// open it. The previous blob is copied to secrets.dpapi.bak-before-machine-<stamp>
// before replacement. A missing secrets file is a no-op (fresh install).
// If the file exists but this account cannot decrypt it, the file is left
// untouched and an error is returned.
func ResealMachine(dir string) error {
	if !secret.Supported() {
		return secret.ErrUnsupported
	}
	path := filepath.Join(dir, SecretsFile)
	blob, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: read %s: %w", SecretsFile, err)
	}
	v, err := openVault(blob)
	if err != nil {
		return fmt.Errorf("store: cannot reseal %s for a LocalSystem service: this Windows account cannot decrypt it (use the account that wrote the file): %w", SecretsFile, err)
	}
	defer v.wipe()
	stamp := time.Now().Format("20060102-150405")
	backup := filepath.Join(dir, fmt.Sprintf("%s.bak-before-machine-%s", SecretsFile, stamp))
	if err := os.WriteFile(backup, blob, 0o600); err != nil {
		return fmt.Errorf("store: backup %s before machine reseal: %w", SecretsFile, err)
	}
	plain := v.encode()
	newBlob, err := secret.ProtectMachine(plain, sealLabel)
	clear(plain)
	if err != nil {
		return fmt.Errorf("store: encrypt %s with local-machine DPAPI: %w", SecretsFile, err)
	}
	tmp, err := writeTemp(dir, SecretsFile+".tmp-reseal-*", newBlob)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := rename(tmp, path); err != nil {
		return fmt.Errorf("store: replace %s after machine reseal: %w", SecretsFile, err)
	}
	syncDir(dir)
	return nil
}
